using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Alerting;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Kella.Infrastructure.Security;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public static class NotificationHooks
{
    public static void MapNotificationHooks(this RouteGroupBuilder group)
    {
        group.MapGet("/whatsapp/{organization:guid}", VerifyWhatsApp);
        group.MapPost("/whatsapp/{organization:guid}", WhatsAppAsync);
        group.MapPost("/voice/{organization:guid}/{deliveryId:guid}/{operation}", VoiceAsync);
    }

    private static IResult VerifyWhatsApp(HttpRequest request, Guid organization, NotificationOptions options)
    {
        var query = request.Query;
        return WhatsAppOrganization(options) == organization && options.Has("WhatsApp:VerifyToken") &&
            query["hub.mode"] == "subscribe" && Equal(query["hub.verify_token"].ToString(), options.Value("WhatsApp:VerifyToken")) &&
            query["hub.challenge"].ToString() is { Length: > 0 and <= 128 } challenge && challenge.All(char.IsAsciiDigit)
            ? Results.Text(challenge) : Results.Unauthorized();
    }

    private static async Task<IResult> WhatsAppAsync(Guid organization, HttpContext http, NotificationOptions options,
        OrgContext org, KellaDbContext db, CommandSigner signer, WhatsAppNotification provider, CancellationToken ct)
    {
        if (WhatsAppOrganization(options) != organization || !options.Has("WhatsApp:AppSecret", "WhatsApp:PhoneId"))
            return Results.Unauthorized();
        if (!LimitBody(http)) return Results.StatusCode(413);
        using var body = new MemoryStream();
        try { await http.Request.Body.CopyToAsync(body, ct); }
        catch (BadHttpRequestException ex) when (ex.StatusCode == 413) { return Results.StatusCode(413); }
        if (body.Length > 131072) return Results.StatusCode(413);
        var payload = body.ToArray();
        var digest = HMACSHA256.HashData(Encoding.UTF8.GetBytes(options.Value("WhatsApp:AppSecret")), payload);
        if (!Equal(http.Request.Headers["X-Hub-Signature-256"].ToString(), "sha256=" + Convert.ToHexStringLower(digest)))
            return Results.Unauthorized();
        JsonDocument document;
        try { document = JsonDocument.Parse(payload); }
        catch (JsonException) { return Results.BadRequest(); }
        using (document)
        {
            if (!await db.IsOrganizationActiveAsync(organization, ct)) return Results.Ok();
            org.Set(organization);
            foreach (var entry in Items(document.RootElement, "entry"))
            foreach (var change in Items(entry, "changes"))
            {
                if (String(change, "field") != "messages") continue;
                var value = Property(change, "value");
                if (String(Property(value, "metadata"), "phone_number_id") != options.Value("WhatsApp:PhoneId")) continue;
                foreach (var receipt in Items(value, "statuses"))
                {
                    var receiptId = String(receipt, "id");
                    var recipient = "+" + String(receipt, "recipient_id");
                    var state = String(receipt, "status");
                    if (receiptId is not { Length: > 0 and <= 512 } || !NotificationOptions.ValidPhone(recipient) ||
                        state is not ("sent" or "delivered" or "read" or "failed")) continue;
                    var delivery = await db.AlertDeliveries.SingleOrDefaultAsync(d => d.Channel == "whatsapp" &&
                        d.ProviderId == receiptId && d.Destination == recipient, ct);
                    if (delivery is null || Rank(state) <= Rank(delivery.ProviderOutcome)) continue;
                    delivery.ProviderOutcome = state;
                    delivery.UpdatedAt = DateTimeOffset.UtcNow;
                    if (!await SaveAsync(db, ct)) return Results.Conflict();
                }
                foreach (var message in Items(value, "messages"))
                {
                    var command = String(Property(message, "text"), "body")?.Trim();
                    var eventKey = String(message, "id");
                    var receiptId = String(Property(message, "context"), "id");
                    var from = "+" + String(message, "from");
                    if (String(message, "type") != "text" || command is not { Length: > 0 and <= 20 } ||
                        eventKey is not { Length: > 0 and <= 512 } || receiptId is not { Length: > 0 and <= 512 } ||
                        !NotificationOptions.ValidPhone(from)) continue;
                    var delivery = await db.AlertDeliveries.AsNoTracking().SingleOrDefaultAsync(d => d.Channel == "whatsapp" &&
                        d.ProviderId == receiptId && d.Destination == from && d.Status == "sent", ct);
                    if (delivery is null || await db.NotificationReplies.AnyAsync(r => r.Provider == "whatsapp" && r.EventKey == eventKey, ct)) continue;
                    var user = await ResponderAsync(db, delivery, ct);
                    var incident = await db.Incidents.SingleOrDefaultAsync(i => i.Id == delivery.IncidentId, ct);
                    if (user is null || incident is null || incident.ReopenedAt > delivery.CreatedAt) continue;
                    var now = DateTimeOffset.UtcNow;
                    var statusQuery = command.Equals("status", StringComparison.OrdinalIgnoreCase) && provider.Configured;
                    if (command.Equals("ack", StringComparison.OrdinalIgnoreCase))
                        IncidentOperations.Acknowledge(db, incident, $"whatsapp:{user.Email}", "whatsapp", now);
                    else if (int.TryParse(command, out var number) && number > 0 && number <= delivery.ActionIds.Count &&
                        delivery.SentAt >= now.AddMinutes(-15) && incident.Status != IncidentStatus.Resolved)
                    {
                        await ApproveAsync(db, signer, delivery.ActionIds[number - 1], incident, user, eventKey, now, ct);
                        continue;
                    }
                    else if (statusQuery)
                    {
                        db.AuditLog.Add(new AuditEntry
                        {
                            OrganizationId = organization, ActorType = "user", ActorId = user.Id.ToString(),
                            Verb = "incident.status_queried", Target = $"incident:{incident.Id}", DataJson = "{\"source\":\"whatsapp\"}",
                        });
                    }
                    else continue;
                    db.NotificationReplies.Add(new NotificationReply { OrganizationId = organization, Provider = "whatsapp", EventKey = eventKey });
                    if (!await SaveAsync(db, ct)) return Results.Conflict();
                    if (statusQuery)
                    {
                        try { await provider.ReplyStatusAsync(from, eventKey, $"INC-{incident.Number}: {incident.Title}\n{incident.Status} · {incident.Severity}\n{incident.Summary}", ct); }
                        catch (Exception ex) when (!ct.IsCancellationRequested &&
                            ex is HttpRequestException or JsonException or InvalidOperationException or OperationCanceledException)
                        {
                            db.AuditLog.Add(new AuditEntry
                            {
                                OrganizationId = organization, ActorType = "system", ActorId = "whatsapp",
                                Verb = "alerts.reply_failed", Target = $"incident:{incident.Id}",
                            });
                            await db.SaveChangesAsync(ct);
                        }
                    }
                }
            }
        }
        return Results.Ok();
    }

    private static async Task<bool> ApproveAsync(KellaDbContext db, CommandSigner signer, Guid actionId, Incident incident,
        User user, string eventKey, DateTimeOffset now, CancellationToken ct)
    {
        var action = await db.Actions.SingleOrDefaultAsync(a => a.Id == actionId && a.IncidentId == incident.Id, ct);
        if (action is null || action.Status != ActionStatus.PendingApproval || action.ExpiresAt <= now ||
            ActionRisk.Classify(action.Kind) == ActionRiskTier.Destructive || ActionKinds.IsInfrastructure(action.Kind) ||
            action.Kind == ActionKinds.EnableSiteWaf || !await ActionPreconditions.CanTargetAsync(db, action, ct) ||
            (!ActionPause.IsRecovery(action.Kind) && await ActionPause.IsPausedAsync(db, user.OrganizationId, ct))) return false;

        await using var transaction = action.Kind == ActionKinds.BlockIp ? await IpActionGate.LockServerAsync(db, action.ServerId, ct) : null;
        if (action.Kind == ActionKinds.BlockIp && action.Params.TryGetValue("ip", out var ip) &&
            await IpActionGate.HasPendingUnblockAsync(db, action.ServerId, ip, ct)) return false;
        action.Status = ActionStatus.Queued;
        action.ApprovedBy = $"whatsapp:{user.Email}";
        action.UpdatedAt = now;
        db.AgentCommands.Add(AgentCommands.Queue(signer, action.ServerId, action.Id, action.Kind,
            new Dictionary<string, string>(action.Params), now.AddMinutes(10)));
        db.AuditLog.Add(new AuditEntry
        {
            OrganizationId = user.OrganizationId, ActorType = "user", ActorId = user.Id.ToString(), Verb = "action.approved",
            Target = $"action:{action.Id}", DataJson = "{\"source\":\"whatsapp\"}", Ts = now,
        });
        db.NotificationReplies.Add(new NotificationReply { OrganizationId = user.OrganizationId, Provider = "whatsapp", EventKey = eventKey });
        if (!await SaveAsync(db, ct)) return false;
        if (transaction is not null) await transaction.CommitAsync(ct);
        return true;
    }

    private static async Task<IResult> VoiceAsync(Guid organization, Guid deliveryId, string operation, HttpContext http,
        NotificationOptions options, OrgContext org, KellaDbContext db, CancellationToken ct)
    {
        if (operation is not ("ack" or "status") || !options.Has("Voice:AuthToken", "Voice:AccountSid") ||
            options.VoiceCallback(organization, deliveryId, operation) is not { } url ||
            http.Request.QueryString.HasValue || !http.Request.HasFormContentType || !LimitBody(http)) return Results.BadRequest();
        IFormCollection form;
        try { form = await http.Request.ReadFormAsync(ct); }
        catch (Exception ex) when (ex is BadHttpRequestException or InvalidDataException) { return Results.BadRequest(); }
        if (form.Count > 64 || form.Any(field => field.Value.Count != 1)) return Results.BadRequest();
        var signed = new StringBuilder(url);
        foreach (var field in form.OrderBy(p => p.Key, StringComparer.Ordinal)) signed.Append(field.Key).Append(field.Value.ToString());
        var signature = Convert.ToBase64String(HMACSHA1.HashData(Encoding.UTF8.GetBytes(options.Value("Voice:AuthToken")), Encoding.UTF8.GetBytes(signed.ToString())));
        if (!Equal(signature, http.Request.Headers["X-Twilio-Signature"].ToString()) ||
            form["AccountSid"] != options.Value("Voice:AccountSid")) return Results.Unauthorized();
        if (!await db.IsOrganizationActiveAsync(organization, ct)) return Results.NotFound();
        org.Set(organization);
        var delivery = await db.AlertDeliveries.SingleOrDefaultAsync(d => d.Id == deliveryId && d.Channel == "voice", ct);
        if (delivery is null || string.IsNullOrWhiteSpace(delivery.ProviderId) || delivery.ProviderId != form["CallSid"] ||
            delivery.Destination != form["To"]) return Results.NotFound();
        if (operation == "status")
        {
            var state = form["CallStatus"].ToString();
            var rank = state == "failed" ? 5 : Rank(state);
            var prior = delivery.ProviderOutcome == "failed" ? 5 : Rank(delivery.ProviderOutcome);
            if (state is ("queued" or "initiated" or "ringing" or "in-progress" or "completed" or "busy" or "failed" or "no-answer" or "canceled") &&
                rank > prior)
            {
                delivery.ProviderOutcome = state;
                delivery.UpdatedAt = DateTimeOffset.UtcNow;
                if (!await SaveAsync(db, ct)) return Results.Conflict();
            }
            return Results.Ok();
        }

        var now = DateTimeOffset.UtcNow;
        var acknowledged = false;
        if (form["Digits"] == "1" && delivery.SentAt >= now.AddMinutes(-15) && await ResponderAsync(db, delivery, ct) is { } user)
        {
            var incident = await db.Incidents.SingleOrDefaultAsync(i => i.Id == delivery.IncidentId, ct);
            if (incident is not null && !(incident.ReopenedAt > delivery.CreatedAt))
            {
                acknowledged = IncidentOperations.Acknowledge(db, incident, $"voice:{user.Email}", "voice", now);
                if (acknowledged && !await SaveAsync(db, ct)) return Results.Conflict();
            }
        }
        return Results.Text(acknowledged ? "<Response><Say>Incident acknowledged.</Say></Response>" : "<Response/>", "application/xml");
    }

    private static Task<User?> ResponderAsync(KellaDbContext db, AlertDelivery delivery, CancellationToken ct) =>
        db.Users.SingleOrDefaultAsync(u => u.Id == delivery.UserId && u.Phone == delivery.Destination &&
            u.Role != UserRole.Viewer && u.TenantAccessId == null && u.WorkspaceAccessId == null, ct);

    private static async Task<bool> SaveAsync(KellaDbContext db, CancellationToken ct)
    {
        try { await db.SaveChangesAsync(ct); return true; }
        catch (DbUpdateConcurrencyException) { db.ChangeTracker.Clear(); return false; }
        catch (DbUpdateException ex) when (ex.InnerException is Npgsql.PostgresException { SqlState: "23505" })
        { db.ChangeTracker.Clear(); return false; }
    }

    private static bool LimitBody(HttpContext http)
    {
        if (http.Request.ContentLength > 131072) return false;
        if (http.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } size)
            size.MaxRequestBodySize = 131072;
        return true;
    }

    private static Guid? WhatsAppOrganization(NotificationOptions options) =>
        Guid.TryParse(options.Value("WhatsApp:OrganizationId"), out var id) ? id : null;

    private static bool Equal(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    private static int Rank(string? state) => state switch
    {
        "queued" or "initiated" or "sent" => 1,
        "ringing" or "delivered" => 2,
        "in-progress" => 3,
        "failed" => 4,
        "completed" or "busy" or "no-answer" or "canceled" or "read" => 5,
        _ => 0,
    };

    private static JsonElement Property(JsonElement value, string name) =>
        value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var property) ? property : default;
    private static string? String(JsonElement value, string name) =>
        Property(value, name) is { ValueKind: JsonValueKind.String } property ? property.GetString() : null;
    private static IEnumerable<JsonElement> Items(JsonElement value, string name) =>
        Property(value, name) is { ValueKind: JsonValueKind.Array } property ? property.EnumerateArray() : [];
}
