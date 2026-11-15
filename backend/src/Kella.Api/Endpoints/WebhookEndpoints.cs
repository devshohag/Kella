using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Alerting;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Kella.Infrastructure.Security;

namespace Kella.Api.Endpoints;

public static class WebhookEndpoints
{
    private static readonly Regex IncidentNumberRegex = new(@"INC-(\d+)", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public static void MapWebhookEndpoints(this WebApplication app)
    {
        var g = app.MapGroup("/api/hooks").WithTags("Webhooks").RequireRateLimiting("webhook");

        g.MapPost("/telegram", async (
            HttpContext http,
            KellaDbContext db,
            OrgContext org,
            CommandSigner signer,
            SenderReleaseService releases,
            TelegramAlertChannel telegram,
            IConfiguration config,
            IHostEnvironment env,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            // Verify X-Telegram-Bot-Api-Secret-Token with constant-time compare
            var expectedSecret = config["Kella:Telegram:WebhookSecretToken"];
            var isDev = env.IsDevelopment();

            if (string.IsNullOrEmpty(expectedSecret))
            {
                if (!isDev)
                {
                    return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
                }
                var logger = loggerFactory.CreateLogger("Kella.Api.Webhooks");
                logger.LogWarning("Kella:Telegram:WebhookSecretToken is not configured. Webhook is unauthenticated in development.");
            }
            else
            {
                var headerSecret = http.Request.Headers["X-Telegram-Bot-Api-Secret-Token"].ToString();
                if (string.IsNullOrEmpty(headerSecret) || !CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(expectedSecret),
                    Encoding.UTF8.GetBytes(headerSecret)))
                {
                    return Results.Unauthorized();
                }
            }

            using var reader = new StreamReader(http.Request.Body);
            var body = await reader.ReadToEndAsync(ct);

            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;

            // Idempotency: repeated update_id does nothing
            long? updateId = null;
            if (root.TryGetProperty("update_id", out var updateIdElem) && updateIdElem.TryGetInt64(out var uid))
            {
                updateId = uid;
                var alreadyProcessed = await db.TelegramUpdates.AnyAsync(u => u.UpdateId == uid, ct);
                if (alreadyProcessed)
                    return Results.Ok();
            }

            if (!root.TryGetProperty("message", out var msg))
                return Results.Ok();

            if (!msg.TryGetProperty("chat", out var chat) || !chat.TryGetProperty("id", out var chatIdElem))
                return Results.Ok();

            var chatId = chatIdElem.ToString();
            var text = msg.TryGetProperty("text", out var t) ? t.GetString()?.Trim() : null;

            if (string.IsNullOrWhiteSpace(text))
                return Results.Ok();

            var organizationId = await CredentialOrganization.TelegramAsync(db, chatId, ct);
            if (organizationId is not Guid id || !await db.IsOrganizationActiveAsync(id, ct))
                return Results.Ok();
            org.Set(id);
            var user = await db.Users
                .FirstOrDefaultAsync(u => u.TelegramChatId == chatId, ct);

            if (user is null || user.Role == UserRole.Viewer || user.WorkspaceAccessId.HasValue || user.TenantAccessId.HasValue)
                return Results.Ok(); // Ignored or unauthorized

            async Task RecordUpdateIdAsync()
            {
                if (!updateId.HasValue) return;
                db.TelegramUpdates.Add(new TelegramUpdate
                {
                    UpdateId = updateId.Value,
                    ProcessedAt = DateTimeOffset.UtcNow,
                });
                await db.SaveChangesAsync(ct);
            }

            // Determine if the message is replying to an alert message
            Incident? targetIncident = null;
            AlertDelivery? targetDelivery = null;
            var replyHadMessageId = false;
            if (msg.TryGetProperty("reply_to_message", out var replyMsg))
            {
                if (replyMsg.TryGetProperty("message_id", out var midElem) && midElem.TryGetInt64(out var rmid))
                {
                    replyHadMessageId = true;
                    // Telegram message ids are only unique per chat, so scope by both.
                    targetDelivery = await db.AlertDeliveries
                        .FirstOrDefaultAsync(d => d.MessageId == rmid && d.ChatId == chatId, ct);
                }

                if (replyMsg.TryGetProperty("text", out var replyText))
                {
                    var replyStr = replyText.GetString() ?? "";
                    var match = IncidentNumberRegex.Match(replyStr);
                    if (match.Success && int.TryParse(match.Groups[1].Value, out var incNum))
                    {
                        targetIncident = await db.Incidents
                            .FirstOrDefaultAsync(i => i.Number == incNum, ct);
                    }
                }
            }

            // A reply carrying a message id must reference an alert delivered to this chat.
            if (replyHadMessageId && targetDelivery == null)
            {
                await RecordUpdateIdAsync();
                await telegram.SendMessageAsync(chatId, "That reply does not match an alert in this chat.", ct);
                return Results.Ok();
            }

            if (targetDelivery != null)
            {
                // The alert text must name the same incident as the delivery it replies to.
                if (targetIncident != null && targetDelivery.IncidentId != targetIncident.Id)
                {
                    await RecordUpdateIdAsync();
                    await telegram.SendMessageAsync(chatId, "That reply does not match this alert.", ct);
                    return Results.Ok();
                }

                if (targetIncident == null)
                {
                    targetIncident = await db.Incidents
                        .FirstOrDefaultAsync(i => i.Id == targetDelivery.IncidentId, ct);
                }
            }
            else if (targetIncident != null)
            {
                targetDelivery = await db.AlertDeliveries
                    .Where(d => d.IncidentId == targetIncident.Id &&
                                d.Channel.ToLower() == "telegram" &&
                                (d.ChatId == chatId || (d.ChatId == null && d.Recipient == user.Email)))
                    .OrderByDescending(d => d.CreatedAt)
                    .FirstOrDefaultAsync(ct);
            }

            // Handle reply commands (SPEC §12): "1", "2", "ack", "status"
            if (int.TryParse(text, out var optionNumber) && optionNumber >= 1)
            {
                if (targetIncident == null)
                {
                    await telegram.SendMessageAsync(chatId, "Reply to an alert message to approve.", ct);
                    return Results.Ok();
                }

                // Map option N stably to the action ID list stored on the alert delivery (or pending actions fallback)
                var actionIds = targetDelivery is { ActionIds.Count: > 0 }
                    ? targetDelivery.ActionIds
                    : await db.Actions
                        .Where(a => a.IncidentId == targetIncident.Id && a.Status == ActionStatus.PendingApproval && (a.ExpiresAt == null || a.ExpiresAt > DateTimeOffset.UtcNow))
                        .OrderBy(a => a.CreatedAt)
                        .ThenBy(a => a.Id)
                        .Select(a => a.Id)
                        .ToListAsync(ct);

                if (optionNumber <= actionIds.Count)
                {
                    var targetActionId = actionIds[optionNumber - 1];
                    var pendingAction = await db.Actions
                        .FirstOrDefaultAsync(a => a.Id == targetActionId, ct);

                    if (pendingAction != null && pendingAction.Status == ActionStatus.PendingApproval &&
                        (pendingAction.ExpiresAt == null || pendingAction.ExpiresAt > DateTimeOffset.UtcNow))
                    {
                        if (pendingAction.Kind == ActionKinds.EnableSiteWaf ||
                            (ActionRisk.Classify(pendingAction.Kind) == ActionRiskTier.Destructive || ActionKinds.IsInfrastructure(pendingAction.Kind)))
                        {
                            await RecordUpdateIdAsync();
                            await telegram.SendMessageAsync(chatId, "Confirm this action in the Kella dashboard.", ct);
                            return Results.Ok();
                        }
                        if (!await ActionPreconditions.CanTargetAsync(db, pendingAction, ct))
                            return Results.Conflict();
                        if (!ActionPause.IsRecovery(pendingAction.Kind) && await ActionPause.IsPausedAsync(db, user.OrganizationId, ct))
                        {
                            await RecordUpdateIdAsync();
                            await telegram.SendMessageAsync(chatId, "Actions are paused for this organization.", ct);
                            return Results.Ok();
                        }
                        await using var ipTransaction = pendingAction.Kind == ActionKinds.BlockIp
                            ? await IpActionGate.LockServerAsync(db, pendingAction.ServerId, ct) : null;
                        if (pendingAction.Kind == ActionKinds.BlockIp && pendingAction.Params.TryGetValue("ip", out var targetIp) &&
                            await IpActionGate.HasPendingUnblockAsync(db, pendingAction.ServerId, targetIp, ct))
                            return Results.Conflict();
                        pendingAction.Status = ActionStatus.Queued;
                        pendingAction.ApprovedBy = $"telegram:{user.Email}";

                        db.AgentCommands.Add(AgentCommands.Queue(
                            signer,
                            pendingAction.ServerId,
                            pendingAction.Id,
                            pendingAction.Kind,
                            new Dictionary<string, string>(pendingAction.Params),
                            DateTimeOffset.UtcNow.AddMinutes(10)));

                        db.AuditLog.Add(new AuditEntry
                        {
                            OrganizationId = pendingAction.OrganizationId,
                            ActorType = "user",
                            ActorId = user.Id.ToString(),
                            Verb = "action.approved",
                            Target = $"action:{pendingAction.Id}",
                            DataJson = JsonSerializer.Serialize(new
                            {
                                source = "telegram",
                                chatId,
                                optionNumber,
                                actionId = pendingAction.Id,
                                incidentId = pendingAction.IncidentId
                            })
                        });

                        if (updateId.HasValue)
                        {
                            db.TelegramUpdates.Add(new TelegramUpdate { UpdateId = updateId.Value, ProcessedAt = DateTimeOffset.UtcNow });
                        }

                        try { await db.SaveChangesAsync(ct); }
                        catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
                        if (ipTransaction is not null) await ipTransaction.CommitAsync(ct);
                        await telegram.SendMessageAsync(chatId, $"Approved action {optionNumber} for INC-{targetIncident.Number}.", ct);
                        return Results.Ok();
                    }
                }

                // Invalid option number or action already approved/not pending
                await telegram.SendMessageAsync(chatId, $"No pending action {optionNumber}", ct);
                if (updateId.HasValue)
                {
                    db.TelegramUpdates.Add(new TelegramUpdate { UpdateId = updateId.Value, ProcessedAt = DateTimeOffset.UtcNow });
                    await db.SaveChangesAsync(ct);
                }
                return Results.Ok();
            }
            else if (text.Equals("ack", StringComparison.OrdinalIgnoreCase))
            {
                if (targetIncident == null)
                {
                    await telegram.SendMessageAsync(chatId, "Reply to an alert message to acknowledge.", ct);
                    return Results.Ok();
                }

                targetIncident.AcknowledgedAt = DateTimeOffset.UtcNow;
                targetIncident.AcknowledgedBy = $"telegram:{user.Email}";

                db.AuditLog.Add(new AuditEntry
                {
                    OrganizationId = targetIncident.OrganizationId,
                    ActorType = "user",
                    ActorId = user.Id.ToString(),
                    Verb = "incident.acknowledged",
                    Target = $"incident:{targetIncident.Id}",
                    DataJson = JsonSerializer.Serialize(new
                    {
                        source = "telegram",
                        chatId,
                        user = user.Email,
                        incident_number = targetIncident.Number
                    })
                });

                if (updateId.HasValue)
                {
                    db.TelegramUpdates.Add(new TelegramUpdate { UpdateId = updateId.Value, ProcessedAt = DateTimeOffset.UtcNow });
                }

                await db.SaveChangesAsync(ct);
                await telegram.SendMessageAsync(chatId, $"Acknowledged INC-{targetIncident.Number}", ct);
            }
            else if (text.Equals("status", StringComparison.OrdinalIgnoreCase))
            {
                if (targetIncident == null)
                {
                    await telegram.SendMessageAsync(chatId, "Reply to an alert message to view status.", ct);
                    return Results.Ok();
                }

                db.AuditLog.Add(new AuditEntry
                {
                    OrganizationId = user.OrganizationId,
                    ActorType = "user",
                    ActorId = user.Id.ToString(),
                    Verb = "incident.status_queried",
                    Target = $"incident:{targetIncident.Id}",
                    DataJson = JsonSerializer.Serialize(new
                    {
                        source = "telegram",
                        chatId,
                        user = user.Email,
                        incident_number = targetIncident.Number
                    })
                });

                if (updateId.HasValue)
                {
                    db.TelegramUpdates.Add(new TelegramUpdate { UpdateId = updateId.Value, ProcessedAt = DateTimeOffset.UtcNow });
                }

                await db.SaveChangesAsync(ct);

                var statusSummary = $"INC-{targetIncident.Number}: {targetIncident.Title}\nStatus: {targetIncident.Status}\nSeverity: {targetIncident.Severity}\n{targetIncident.Summary}";
                await telegram.SendMessageAsync(chatId, statusSummary, ct);
            }
            else if (text.Equals("release", StringComparison.OrdinalIgnoreCase))
            {
                if (targetIncident == null)
                {
                    await telegram.SendMessageAsync(chatId, "Reply to an alert message to release a held sender.", ct);
                    return Results.Ok();
                }

                var released = await releases.QueueForIncidentAsync(
                    targetIncident.Id, "user", user.Id.ToString(), "telegram", ct);

                if (updateId.HasValue)
                {
                    db.TelegramUpdates.Add(new TelegramUpdate { UpdateId = updateId.Value, ProcessedAt = DateTimeOffset.UtcNow });
                    await db.SaveChangesAsync(ct);
                }

                await telegram.SendMessageAsync(chatId,
                    released > 0
                        ? $"Queued release for {released} held sender(s) on INC-{targetIncident.Number}."
                        : $"No held sender to release on INC-{targetIncident.Number}.",
                    ct);
            }

            return Results.Ok();
        });
    }
}
