using System.Net;
using System.Net.Mail;
using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Alerting;

public sealed class AlertDispatcher(KellaDbContext db, IEnumerable<IAlertChannel> channels,
    WebhookAlertChannel webhooks, ILogger<AlertDispatcher> logger)
{
    public static bool Configured(IAlertChannel channel) => channel switch
    {
        INotificationTransport transport => transport.Configured,
        TelegramAlertChannel telegram => telegram.Configured,
        _ => true,
    };

    public static string? Destination(AlertChannelKind kind, User user) => kind switch
    {
        AlertChannelKind.Email => user.Email,
        AlertChannelKind.Telegram => user.TelegramChatId,
        _ => NotificationOptions.ValidPhone(user.Phone) ? user.Phone : null,
    };

    public async Task DispatchAsync(Guid id, DateTimeOffset now, CancellationToken ct)
    {
        var delivery = await db.AlertDeliveries.AsNoTracking().SingleOrDefaultAsync(d => d.Id == id, ct);
        if (delivery is null || delivery.Status != "pending" || delivery.NextAttemptAt > now || delivery.PayloadJson is null)
            return;
        var tracked = db.AlertDeliveries.Local.FirstOrDefault(d => d.Id == id);
        if (tracked is not null) db.Entry(tracked).State = EntityState.Detached;
        db.Attach(delivery);
        var message = JsonSerializer.Deserialize<AlertMessage>(delivery.PayloadJson)!;
        var incident = await db.Incidents.AsNoTracking().SingleOrDefaultAsync(i => i.Id == delivery.IncidentId, ct);
        var kind = Enum.Parse<AlertChannelKind>(delivery.Channel, true);
        var orgWebhook = WebhookAlertChannel.IsOrgWebhookKind(kind);
        var user = await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Id == delivery.UserId &&
            u.Role != UserRole.Viewer && u.WorkspaceAccessId == null && u.TenantAccessId == null, ct);
        var channel = channels.LastOrDefault(c => c.Kind == kind);
        var orgChannel = orgWebhook
            ? await db.OrgAlertChannels.AsNoTracking().FirstOrDefaultAsync(c =>
                c.Kind == delivery.Channel && c.Url == delivery.Destination && c.Enabled, ct)
            : null;
        if ((orgWebhook ? orgChannel is null : user is null || channel is null || !Configured(channel) ||
                Destination(kind, user!) != delivery.Destination) ||
            incident is null || incident.ReopenedAt > delivery.CreatedAt ||
            (incident.Status == IncidentStatus.Resolved && (message.Severity != Severity.Info || incident.Subtype != "server.down")) ||
            (delivery.IsEscalation && incident.AcknowledgedAt.HasValue))
        {
            delivery.Status = "skipped";
            delivery.UpdatedAt = now;
            await SaveAsync(ct);
            return;
        }

        delivery.Status = "sending";
        delivery.Attempts++;
        delivery.UpdatedAt = now;
        if (!await SaveAsync(ct)) return;

        try
        {
            if (kind == AlertChannelKind.Telegram)
            {
                var thread = await db.AlertDeliveries.AsNoTracking()
                    .Where(d => d.IncidentId == delivery.IncidentId && d.Status == "sent" && d.Channel == "telegram" &&
                        d.MessageId != null && (d.ChatId == delivery.ChatId || (d.ChatId == null && user != null && d.Recipient == user.Email)))
                    .OrderByDescending(d => d.CreatedAt).ThenByDescending(d => d.MessageId).Select(d => d.MessageId)
                    .FirstOrDefaultAsync(ct);
                message = message with { ReplyToMessageId = thread };
            }
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(30));
            if (orgWebhook)
                await webhooks.SendAsync(orgChannel!, message, deadline.Token);
            else if (channel is INotificationTransport transport)
                delivery.ProviderId = await transport.DeliverAsync(user!, message, deadline.Token);
            else
                delivery.MessageId = await channel!.SendAsync(user!, message, deadline.Token);
            delivery.Status = "sent";
            delivery.SentAt = DateTimeOffset.UtcNow;
            delivery.NextAttemptAt = null;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            var retryable = ex is HttpRequestException { StatusCode: HttpStatusCode.TooManyRequests } ||
                ex is SmtpException smtp && (int)smtp.StatusCode is >= 400 and <= 499;
            delivery.Status = retryable && delivery.Attempts < 4 ? "pending" :
                ex is OperationCanceledException or HttpRequestException { StatusCode: null } ? "uncertain" : "failed";
            delivery.NextAttemptAt = delivery.Status == "pending"
                ? DateTimeOffset.UtcNow.AddMinutes(1 << delivery.Attempts) : null;
            logger.LogWarning("Notification {DeliveryId} on {Channel}: {Status}", id, delivery.Channel, delivery.Status);
        }
        delivery.UpdatedAt = DateTimeOffset.UtcNow;
        await SaveAsync(ct);

        async Task<bool> SaveAsync(CancellationToken token)
        {
            try { await db.SaveChangesAsync(token); return true; }
            catch (DbUpdateConcurrencyException)
            {
                db.Entry(delivery).State = EntityState.Detached;
                return false;
            }
        }
    }
}

public sealed class AlertDeliveryWorker(IServiceScopeFactory scopes, ILogger<AlertDeliveryWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        while (await timer.WaitForNextTickAsync(ct))
        {
            try { await ProcessAsync(ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested) { logger.LogError(ex, "Notification sweep failed"); }
        }
    }

    public async Task ProcessAsync(CancellationToken ct)
    {
        using var discovery = scopes.CreateScope();
        var organizations = await discovery.ServiceProvider.GetRequiredService<KellaDbContext>().Organizations.AsNoTracking()
            .Where(o => o.DisabledAt == null).ToListAsync(ct);
        foreach (var organization in organizations)
        {
            using var scope = scopes.CreateScope();
            var services = scope.ServiceProvider;
            services.GetRequiredService<OrgContext>().Set(organization.Id);
            var db = services.GetRequiredService<KellaDbContext>();
            var now = DateTimeOffset.UtcNow;
            var stale = await db.AlertDeliveries.Where(d => d.Status == "sending" && d.UpdatedAt < now.AddMinutes(-2))
                .Take(100).ToListAsync(ct);
            foreach (var delivery in stale)
            {
                delivery.Status = "uncertain";
                delivery.UpdatedAt = now;
            }
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { db.ChangeTracker.Clear(); }
            var pending = await db.AlertDeliveries.AsNoTracking()
                .Where(d => d.Status == "pending" && d.NextAttemptAt <= now && d.PayloadJson != null)
                .OrderBy(d => d.NextAttemptAt).ThenBy(d => d.Id).Take(100).Select(d => d.Id).ToListAsync(ct);
            var dispatcher = services.GetRequiredService<AlertDispatcher>();
            foreach (var id in pending) await dispatcher.DispatchAsync(id, now, ct);

            if (services.GetRequiredService<IAlertRouter>() is not AlertRouter router) continue;
            var missing = await db.Incidents.AsNoTracking().Where(i => i.Status != IncidentStatus.Resolved &&
                !db.AlertDeliveries.Any(d => d.IncidentId == i.Id && d.Channel == "dashboard" && !d.IsEscalation &&
                    d.Severity >= i.Severity && (i.ReopenedAt == null || d.CreatedAt >= i.ReopenedAt)))
                .OrderByDescending(i => i.Severity).ThenBy(i => i.OpenedAt).Take(100).ToListAsync(ct);
            foreach (var incident in missing) await router.RouteAsync(incident, ct);

            var policy = NotificationPolicy.Read(organization.Settings);
            // Phase E reminders: unacknowledged critical/down incidents re-alert
            // every ReminderMinutes, capped at ReminderMax, via the same channels.
            if (policy.ReminderMax > 0)
            {
                var reminderDue = now.AddMinutes(-policy.ReminderMinutes);
                var remind = await db.Incidents.Where(i => i.Status != IncidentStatus.Resolved &&
                        i.AcknowledgedAt == null && i.Severity >= Severity.Critical &&
                        i.ReminderCount < policy.ReminderMax &&
                        (i.LastReminderAt ?? i.ReopenedAt ?? i.OpenedAt) <= reminderDue)
                    .OrderBy(i => i.OpenedAt).Take(50).ToListAsync(ct);
                foreach (var incident in remind)
                {
                    incident.ReminderCount++;
                    incident.LastReminderAt = now;
                    incident.UpdatedAt = now;
                }
                if (remind.Count > 0)
                {
                    await db.SaveChangesAsync(ct);
                    foreach (var incident in remind) await router.RouteReminderAsync(incident, ct);
                }
            }
            if (policy.Backup.Length == 0) continue;
            var due = now.AddMinutes(-policy.EscalationMinutes);
            var incidents = await db.Incidents.AsNoTracking()
                .Where(i => i.Status != IncidentStatus.Resolved && i.AcknowledgedAt == null && i.Severity >= Severity.Critical &&
                    (i.ReopenedAt ?? i.OpenedAt) <= due &&
                    !db.AlertDeliveries.Any(d => d.IncidentId == i.Id && d.IsEscalation &&
                        (i.ReopenedAt == null || d.CreatedAt >= i.ReopenedAt)))
                .OrderBy(i => i.OpenedAt).Take(100).ToListAsync(ct);
            foreach (var incident in incidents) await router.RouteAsync(incident, true, ct);
        }
    }
}
