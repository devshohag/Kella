using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Alerting;

public sealed class AlertRouter(KellaDbContext db, OrgContext org, IEnumerable<IAlertChannel> channels, AlertDispatcher dispatcher) : IAlertRouter
{
    public static string[] Defaults(Severity severity) => severity switch
    {
        Severity.Info => ["dashboard"],
        Severity.Warning => ["dashboard", "telegram", "slack", "discord", "teams", "googlechat", "webhook"],
        Severity.Critical => ["dashboard", "email", "telegram", "whatsapp", "slack", "discord", "teams", "googlechat", "pagerduty", "opsgenie", "webhook"],
        _ => ["dashboard", "email", "telegram", "whatsapp", "voice", "slack", "discord", "teams", "googlechat", "pagerduty", "opsgenie", "webhook"],
    };

    public Task RouteAsync(Incident incident, CancellationToken ct) => RouteAsync(incident, false, ct);

    /// <summary>Phase E reminder: re-alert an unacknowledged critical incident, bypassing dedup.</summary>
    public async Task RouteReminderAsync(Incident incident, CancellationToken ct)
    {
        if (incident.OrganizationId != org.OrganizationId) return;
        var deliveries = await PlanAsync(incident.Id, incident.OrganizationId, false, ct, reminder: true);
        foreach (var id in deliveries)
            await dispatcher.DispatchAsync(id, DateTimeOffset.UtcNow, ct);
    }

    public async Task RouteAsync(Incident incident, bool escalation, CancellationToken ct)
    {
        if (incident.OrganizationId != org.OrganizationId) return;
        var deliveries = await PlanAsync(incident.Id, incident.OrganizationId, escalation, ct);
        foreach (var id in deliveries)
            await dispatcher.DispatchAsync(id, DateTimeOffset.UtcNow, ct);
    }

    private async Task<List<Guid>> PlanAsync(Guid id, Guid organizationId, bool escalation, CancellationToken ct, bool reminder = false)
    {
        await using var transaction = await IpActionGate.LockDeliveryAsync(db, organizationId, ct);
        var organization = await db.Organizations.AsNoTracking().SingleOrDefaultAsync(o => o.Id == organizationId && o.DisabledAt == null, ct);
        var incident = await db.Incidents.AsNoTracking().SingleOrDefaultAsync(i => i.Id == id, ct);
        if (organization is null || incident is null) return [];
        var policy = NotificationPolicy.Read(organization.Settings);
        var now = DateTimeOffset.UtcNow;
        if (escalation && (incident.Status == IncidentStatus.Resolved || incident.AcknowledgedAt.HasValue ||
            incident.Severity < Severity.Critical || policy.Backup.Length == 0 ||
            (incident.ReopenedAt ?? incident.OpenedAt).AddMinutes(policy.EscalationMinutes) > now))
            return [];

        var recovery = incident.Subtype == "server.down" && incident.Status == IncidentStatus.Resolved;
        if (!recovery && incident.Status == IncidentStatus.Resolved) return [];

        var actions = await db.Actions.AsNoTracking()
            .Where(a => a.IncidentId == id && a.Status == ActionStatus.PendingApproval &&
                (!a.ExpiresAt.HasValue || a.ExpiresAt > now))
            .OrderBy(a => a.CreatedAt).ThenBy(a => a.Id).ToListAsync(ct);
        // Retain every ID for deduplication. Only the first eight choices are printed in provider messages.
        var actionIds = actions.Select(a => a.Id).ToList();
        var history = await db.AlertDeliveries.AsNoTracking().Where(d => d.IncidentId == id).ToListAsync(ct);
        var generation = history.Where(d => d.IsEscalation == escalation &&
            (incident.ReopenedAt is null || d.CreatedAt >= incident.ReopenedAt)).ToList();
        if (escalation && generation.Count > 0) return [];
        if (recovery && generation.Any(d => d.Severity == Severity.Info)) return [];
        if (!reminder && !recovery && generation.Count > 0 && incident.Severity <= generation.Max(d => d.Severity ?? Severity.Info))
        {
            var announced = generation.SelectMany(d => d.ActionIds).ToHashSet();
            if (actionIds.All(announced.Contains)) return [];
        }

        var route = await db.AlertRoutes.AsNoTracking().SingleOrDefaultAsync(r => r.Severity == incident.Severity, ct);
        var selected = (route?.Channels ?? [.. Defaults(incident.Severity)])
            .Append("dashboard").Distinct(StringComparer.OrdinalIgnoreCase);
        var users = await db.Users.AsNoTracking()
            .Where(u => u.Role != UserRole.Viewer && u.WorkspaceAccessId == null && u.TenantAccessId == null)
            .OrderBy(u => u.Email).ToListAsync(ct);
        var roster = escalation ? policy.Backup : policy.Primary;
        if (escalation || roster.Length > 0)
            users = users.Where(u => roster.Contains(u.Id)).ToList();

        var server = await db.Servers.AsNoTracking().FirstOrDefaultAsync(s => s.Id == incident.ServerId, ct);
        var evidence = await db.Findings.AsNoTracking().Where(f => f.IncidentId == id)
            .OrderBy(f => f.FirstSeen).Select(f => f.Evidence).FirstOrDefaultAsync(ct);
        var plain = IncidentPlainLine.Describe(incident, evidence,
            actions.FirstOrDefault()?.Label);
        var body = (plain == incident.Summary.Trim() ? incident.Summary : plain + "\n" + incident.Summary)
            + (server is null ? "" : $"\nServer: {server.Name} ({server.PublicIp ?? server.Hostname})");
        var title = recovery ? $"Server {server?.Name ?? "reporting agent"} resumed reporting" : incident.Title;
        if (escalation) title = "Escalation: " + title;
        if (reminder) title = "Reminder: " + title;
        var message = new AlertMessage(id, incident.Number, recovery ? Severity.Info : incident.Severity, title, body,
            actions.Take(8).Select(a => a.Label ?? a.Kind).ToList());

        var created = new List<Guid>();
        foreach (var raw in selected)
        {
            var channelName = raw.ToLowerInvariant();
            if (channelName == "dashboard")
            {
                Add(channelName, "dashboard", "sent", null, null);
                continue;
            }

            if (!Enum.TryParse<AlertChannelKind>(channelName, true, out var kind) || !Enum.IsDefined(kind))
            {
                Add(channelName, "Unavailable", "skipped", null, null);
                continue;
            }
            // Organization webhook destinations (Slack/Discord/Teams/Google Chat/
            // PagerDuty/Opsgenie/generic, L8): one
            // delivery per configured channel, no user recipient.
            if (WebhookAlertChannel.IsOrgWebhookKind(kind))
            {
                var destinations = await db.OrgAlertChannels.AsNoTracking()
                    .Where(c => c.Kind == channelName && c.Enabled).OrderBy(c => c.CreatedAt).ToListAsync(ct);
                if (destinations.Count == 0) Add(channelName, "No channel configured", "skipped", null, null);
                foreach (var destination in destinations)
                    Add(channelName, destination.Name.Length > 0 ? destination.Name : channelName,
                        "pending", null, destination.Url);
                continue;
            }
            if (channels.LastOrDefault(c => c.Kind == kind) is not { } channel || !AlertDispatcher.Configured(channel) ||
                (kind == AlertChannelKind.Voice && message.Severity < Severity.Critical))
            {
                Add(channelName, "Unavailable", "skipped", null, null);
                continue;
            }

            var targets = users.Select(u => (User: u, Address: AlertDispatcher.Destination(kind, u)))
                .Where(x => !string.IsNullOrWhiteSpace(x.Address)).ToList();
            if (targets.Count == 0) Add(channelName, "No recipient", "skipped", null, null);
            foreach (var target in targets)
                Add(channelName, target.User.Email, "pending", target.User, target.Address);
        }

        await db.SaveChangesAsync(ct);
        if (transaction is not null) await transaction.CommitAsync(ct);
        return created;

        void Add(string channel, string recipient, string status, User? user, string? address)
        {
            var input = $"{id:N}|{incident.ReopenedAt?.UtcTicks}|{escalation}|{recovery}|{incident.Severity}|{string.Join(',', actionIds)}|{channel}|{user?.Id:N}|{address}";
            var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(input)));
            var delivery = new AlertDelivery
            {
                OrganizationId = organizationId, IncidentId = id, Channel = channel, Recipient = recipient,
                Status = status, Severity = message.Severity, ActionIds = user is null ? actionIds : actionIds.Take(8).ToList(), UserId = user?.Id,
                Destination = address, ChatId = channel == "telegram" ? address : null, DeliveryKey = key,
                SentAt = status == "sent" ? now : null, IsEscalation = escalation, CreatedAt = now, UpdatedAt = now,
            };
            if (status == "pending")
            {
                delivery.NextAttemptAt = channel == "email" ? now : policy.NextAllowed(now, message.Severity);
                delivery.PayloadJson = JsonSerializer.Serialize(message with { OrganizationId = organizationId, DeliveryId = delivery.Id });
                created.Add(delivery.Id);
            }
            db.AlertDeliveries.Add(delivery);
        }
    }
}
