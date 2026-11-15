using System.Text.Json;
using System.Net.Mail;
using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Alerting;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public static class NotificationSettingsEndpoints
{
    public sealed record ContactInput(string? Phone, string? TelegramChatId);

    public static void MapNotificationSettings(this RouteGroupBuilder admin)
    {
        admin.MapGet("/settings/alerts/on-call", async (KellaDbContext db, OrgContext org,
            IEnumerable<IAlertChannel> channels, NotificationOptions options, CancellationToken ct) =>
        {
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == org.OrganizationId, ct);
            var contacts = await Eligible(db).OrderBy(u => u.Email).Take(250)
                .Select(u => new { u.Id, u.Name, u.Email, u.Phone, u.TelegramChatId }).ToListAsync(ct);
            var configured = channels.GroupBy(c => c.Kind).ToDictionary(g => g.Key.ToString().ToLowerInvariant(), g =>
                AlertDispatcher.Configured(g.Last()) && (g.Key != AlertChannelKind.WhatsApp ||
                    (Guid.TryParse(options.Value("WhatsApp:OrganizationId"), out var owner) && owner == organization.Id)));
            return Results.Ok(new { policy = NotificationPolicy.Read(organization.Settings), contacts, configured });
        });
        admin.MapPut("/settings/alerts/on-call", async (NotificationPolicy policy, KellaDbContext db, OrgContext org,
            HttpContext http, CancellationToken ct) =>
        {
            if (!policy.IsValid()) return Results.BadRequest();
            var ids = policy.Primary.Concat(policy.Backup).ToArray();
            if (await Eligible(db).CountAsync(u => ids.Contains(u.Id), ct) != ids.Length) return Results.BadRequest();
            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            organization.Settings[NotificationPolicy.SettingsKey] = JsonSerializer.Serialize(policy);
            TenantEndpoints.Audit(db, organization.Id, http, "alerts.on_call_updated", "notification_policy");
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            return Results.NoContent();
        });
        admin.MapPut("/settings/alerts/contacts/{id:guid}", async (Guid id, ContactInput input, KellaDbContext db,
            HttpContext http, CancellationToken ct) =>
        {
            var user = await Eligible(db).SingleOrDefaultAsync(u => u.Id == id, ct);
            if (user is null) return Results.NotFound();
            var phone = NullWhenBlank(input.Phone);
            var chat = NullWhenBlank(input.TelegramChatId);
            if (phone is not null && !NotificationOptions.ValidPhone(phone)) return Results.BadRequest();
            if (chat is not null && (!long.TryParse(chat, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out var chatId) || chatId <= 0 ||
                chatId.ToString(System.Globalization.CultureInfo.InvariantCulture) != chat)) return Results.BadRequest();
            if (await db.Users.AnyAsync(u => u.Id != id &&
                ((phone != null && u.Phone == phone) || (chat != null && u.TelegramChatId == chat)), ct)) return Results.Conflict();
            user.Phone = phone;
            user.TelegramChatId = chat;
            TenantEndpoints.Audit(db, user.OrganizationId, http, "alerts.contact_updated", $"user:{id}");
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateException ex) when (ex.InnerException is Npgsql.PostgresException { SqlState: "23505" })
            { return Results.Conflict(); }
            return Results.NoContent();
        });
        admin.MapPost("/settings/alerts/test/{channelName}", (string channelName, KellaDbContext db, HttpContext http,
            IEnumerable<IAlertChannel> channels, CancellationToken ct) => TestAsync(channelName, db, http, channels, ct))
            .RequireRateLimiting("webhook");
    }

    public static async Task<IResult> TestAsync(string channelName, KellaDbContext db, HttpContext http,
        IEnumerable<IAlertChannel> channels, CancellationToken ct)
    {
        if (!Enum.TryParse<AlertChannelKind>(channelName, true, out var kind) || !Enum.IsDefined(kind))
            return Results.BadRequest();
        if (!Guid.TryParse(http.User.FindFirst("sub")?.Value, out var id)) return Results.Unauthorized();
        var user = await Eligible(db).SingleOrDefaultAsync(u => u.Id == id, ct);
        if (user is null || string.IsNullOrWhiteSpace(AlertDispatcher.Destination(kind, user)))
            return Results.Problem("Register a recipient on your account first.", statusCode: 400);
        var channel = channels.LastOrDefault(c => c.Kind == kind);
        if (channel is null || !AlertDispatcher.Configured(channel))
            return Results.Problem("This channel is unavailable.", statusCode: 503);
        var sent = true;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(20));
            await channel.SendAsync(user, new AlertMessage(Guid.Empty, 0, Severity.Info, "Test alert", "Kella channel test.", []), timeout.Token);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested &&
            ex is HttpRequestException or SmtpException or InvalidOperationException or OperationCanceledException or FormatException or JsonException)
        { sent = false; }
        TenantEndpoints.Audit(db, user.OrganizationId, http, sent ? "alerts.tested" : "alerts.test_failed", channelName.ToLowerInvariant());
        await db.SaveChangesAsync(ct);
        return sent ? Results.NoContent() : Results.Problem("The channel did not confirm acceptance.", statusCode: 502);
    }

    private static IQueryable<User> Eligible(KellaDbContext db) =>
        db.Users.Where(u => u.Role != UserRole.Viewer && u.WorkspaceAccessId == null && u.TenantAccessId == null);
    private static string? NullWhenBlank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
