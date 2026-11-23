using System.Text.Json;
using Kella.Core;
using Kella.Core.Ai;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Reports;

public sealed record ReportScope(Guid OrganizationId, Guid? WorkspaceId, Guid? TenantId);
public sealed record ReportRange(DateTimeOffset From, DateTimeOffset To, string Kind, Guid? TargetId);
public sealed record ReportIncident(Guid Id, int Number, string Type, string Severity, string Status, DateTimeOffset OpenedAt,
    double? AcknowledgementSeconds, double? ContainmentSeconds);
public sealed record ReportFinding(Guid Id, Guid? IncidentId, string Rule, string Severity, DateTimeOffset At);
public sealed record ReportAction(Guid Id, Guid? IncidentId, string Kind, string Outcome, DateTimeOffset? ExecutedAt);
public sealed record ReportHealth(Guid ServerId, string EventType, string Severity, DateTimeOffset At);
public sealed record ReportAnalysis(Guid IncidentId, string? Provider, JsonElement Explanation);
public sealed record OperationalReport(ReportRange Range, IReadOnlyList<ReportIncident> Incidents,
    IReadOnlyList<ReportFinding> Findings, IReadOnlyList<ReportAction> Actions, IReadOnlyList<ReportHealth> Health,
    IReadOnlyList<ReportAnalysis> AiAnalyses, bool Truncated);

public sealed class OperationalReports(KellaDbContext db, IOrgContext org)
{
    private const int RowLimit = 1000;
    private static readonly string[] HealthTypes =
    [
        EventTypes.ServerHeartbeat, EventTypes.ServiceDown, EventTypes.ServiceUp, EventTypes.MailQueueSize, EventTypes.MailFilterHealth,
        EventTypes.WebSourceStatus, EventTypes.DatabaseHealth, EventTypes.VoiceSipAuthFailed,
        EventTypes.DockerSource, EventTypes.DockerScanner, EventTypes.KubernetesSource,
    ];

    public static bool IsValid(ReportRange range) => range.From < range.To &&
        range.To - range.From <= TimeSpan.FromDays(92) &&
        (range.Kind == "organization" && range.TargetId is null ||
            range.Kind is "customer" or "server" or "site" or "mailbox" or "trunk" or "cluster" && range.TargetId.HasValue);

    public async Task<OperationalReport?> BuildAsync(ReportScope scope, ReportRange range, CancellationToken ct)
    {
        if (org.OrganizationId != scope.OrganizationId || !IsValid(range)) return null;
        range = range with { From = range.From.ToUniversalTime(), To = range.To.ToUniversalTime() };
        var incidents = db.Incidents.AsNoTracking().Where(i =>
            (!scope.WorkspaceId.HasValue || i.WorkspaceId == scope.WorkspaceId) &&
            (!scope.TenantId.HasValue || i.TenantId == scope.TenantId));
        var findings = db.Findings.AsNoTracking().Where(f =>
            (!scope.WorkspaceId.HasValue || f.WorkspaceId == scope.WorkspaceId) &&
            (!scope.TenantId.HasValue || f.TenantId == scope.TenantId));
        var events = db.Events.AsNoTracking().Where(e =>
            (!scope.WorkspaceId.HasValue || e.WorkspaceId == scope.WorkspaceId) &&
            (!scope.TenantId.HasValue || e.TenantId == scope.TenantId));
        var restricted = scope.WorkspaceId.HasValue || scope.TenantId.HasValue;
        string? mailboxIdentifier = null;
        var mailboxLimited = false;
        if (range.Kind == "customer")
        {
            if (scope.TenantId.HasValue && scope.TenantId != range.TargetId) return null;
            var owned = await db.Tenants.AnyAsync(t => t.Id == range.TargetId, ct);
            if (scope.WorkspaceId.HasValue)
                owned = owned && (await incidents.AnyAsync(i => i.TenantId == range.TargetId, ct) ||
                    await db.Assets.AnyAsync(a => a.TenantId == range.TargetId && a.WorkspaceId == scope.WorkspaceId, ct));
            if (!owned) return null;
            incidents = incidents.Where(i => i.TenantId == range.TargetId);
            findings = findings.Where(f => f.TenantId == range.TargetId);
            events = events.Where(e => e.TenantId == range.TargetId);
        }
        else if (range.Kind is "server" or "cluster")
        {
            if (restricted && !await incidents.AnyAsync(i => i.ServerId == range.TargetId, ct) &&
                !await events.AnyAsync(e => e.ServerId == range.TargetId, ct)) return null;
            if (!await db.Servers.AnyAsync(s => s.Id == range.TargetId, ct)) return null;
            incidents = incidents.Where(i => i.ServerId == range.TargetId);
            findings = findings.Where(f => f.ServerId == range.TargetId);
            events = events.Where(e => e.ServerId == range.TargetId);
            if (range.Kind == "cluster")
            {
                incidents = incidents.Where(i => i.Type == "kubernetes" || i.Type.StartsWith("kubernetes."));
                findings = findings.Where(f => f.RuleCode.StartsWith("kubernetes."));
                events = events.Where(e => e.Type.StartsWith("kubernetes."));
            }
        }
        else if (range.TargetId is Guid assetId)
        {
            var kind = range.Kind switch { "site" => AssetKind.Site, "mailbox" => AssetKind.Mailbox, _ => AssetKind.SipTrunk };
            var asset = await db.Assets.AsNoTracking().SingleOrDefaultAsync(a => a.Id == assetId && a.Kind == kind &&
                (!scope.WorkspaceId.HasValue || a.WorkspaceId == scope.WorkspaceId) &&
                (!scope.TenantId.HasValue || a.TenantId == scope.TenantId), ct);
            if (asset is null) return null;
            var suffix = ":" + assetId.ToString("D");
            var assetFindings = findings.Where(f => f.WorkspaceId == asset.WorkspaceId && f.TenantId == asset.TenantId &&
                (asset.ServerId == null || f.ServerId == asset.ServerId) && f.LastSeen >= range.From && f.FirstSeen < range.To);
            var linked = incidents.Where(i => i.Type.EndsWith(suffix)).Select(i => i.Id);
            if (kind == AssetKind.Mailbox)
            {
                // Mailbox rules carry the affected mailbox in structured finding evidence.
                var mailboxRows = await assetFindings.Where(f => f.RuleCode.StartsWith("mail."))
                    .OrderByDescending(f => f.LastSeen).ThenBy(f => f.Id).Take(RowLimit + 1).ToListAsync(ct);
                mailboxIdentifier = asset.Identifier;
                mailboxLimited = mailboxRows.Count > RowLimit;
                var mailboxFindings = mailboxRows.Where(f =>
                    string.Equals(f.Evidence.GetValueOrDefault("mailbox"), asset.Identifier, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(f.Evidence.GetValueOrDefault("sender"), asset.Identifier, StringComparison.OrdinalIgnoreCase))
                    .Select(f => f.Id).ToArray();
                linked = linked.Union(assetFindings.Where(f => mailboxFindings.Contains(f.Id) && f.IncidentId != null)
                    .Select(f => f.IncidentId!.Value));
                assetFindings = assetFindings.Where(f => mailboxFindings.Contains(f.Id));
            }
            incidents = incidents.Where(i => linked.Contains(i.Id) && i.WorkspaceId == asset.WorkspaceId &&
                i.TenantId == asset.TenantId && (asset.ServerId == null || i.ServerId == asset.ServerId));
            findings = assetFindings.Where(f => f.IncidentId != null && linked.Contains(f.IncidentId.Value));
            events = events.Where(e => e.AssetId == assetId && e.WorkspaceId == asset.WorkspaceId && e.TenantId == asset.TenantId);
        }

        var windowIncidents = incidents.Where(i => i.OpenedAt < range.To && (i.ResolvedAt == null || i.ResolvedAt >= range.From));
        var incidentRows = await windowIncidents.OrderBy(i => i.OpenedAt).ThenBy(i => i.Id).Take(RowLimit + 1)
            .Select(i => new { i.Id, i.Number, i.Type, i.Severity, i.Status, i.OpenedAt, i.AcknowledgedAt, i.ContainedAt }).ToListAsync(ct);
        var incidentIds = incidentRows.Take(RowLimit).Select(i => i.Id).ToArray();
        var findingRows = await findings.Where(f => f.FirstSeen < range.To && f.LastSeen >= range.From)
            .OrderBy(f => f.FirstSeen).ThenBy(f => f.Id).Take(RowLimit + 1)
            .Select(f => new ReportFinding(f.Id, f.IncidentId, f.RuleCode, f.Severity.ToString(), f.FirstSeen)).ToListAsync(ct);
        var actions = await db.Actions.AsNoTracking().Where(a => a.IncidentId != null && incidentIds.Contains(a.IncidentId.Value) &&
            a.CreatedAt < range.To && (a.CreatedAt >= range.From || a.ExecutedAt >= range.From))
            .OrderBy(a => a.CreatedAt).ThenBy(a => a.Id).Take(RowLimit + 1)
            .Select(a => new { a.Id, a.IncidentId, a.Kind, a.Status, a.ExecutedAt, a.Params }).ToListAsync(ct);
        var actionRows = actions.Where(a => mailboxIdentifier is null ||
                string.Equals(a.Params.GetValueOrDefault("sender"), mailboxIdentifier, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a.Params.GetValueOrDefault("mailbox"), mailboxIdentifier, StringComparison.OrdinalIgnoreCase))
            .Select(a => new ReportAction(a.Id, a.IncidentId, a.Kind, a.Status.ToString(), a.ExecutedAt)).ToArray();
        var healthRows = await events.Where(e => e.Ts >= range.From && e.Ts < range.To && HealthTypes.Contains(e.Type))
            .OrderBy(e => e.Ts).ThenBy(e => e.Id).Take(RowLimit + 1)
            .Select(e => new ReportHealth(e.ServerId, e.Type, e.Severity.ToString(), e.Ts)).ToListAsync(ct);
        var analyses = await db.IncidentAnalysisJobs.AsNoTracking().Where(j => mailboxIdentifier == null && incidentIds.Contains(j.IncidentId) &&
            j.Status == AnalysisStatus.Succeeded && j.AnalysisJson != null)
            .OrderBy(j => j.IncidentId).Select(j => new { j.IncidentId, j.Provider, j.AnalysisJson }).ToListAsync(ct);
        return new OperationalReport(range, incidentRows.Take(RowLimit)
            .Select(i => new ReportIncident(i.Id, i.Number, i.Type, i.Severity.ToString(), i.Status.ToString(), i.OpenedAt,
                Seconds(i.OpenedAt, i.AcknowledgedAt), Seconds(i.OpenedAt, i.ContainedAt))).ToArray(),
            findingRows.Take(RowLimit).ToArray(), actionRows.Take(RowLimit).ToArray(), healthRows.Take(RowLimit).ToArray(),
            analyses.Select(j => new ReportAnalysis(j.IncidentId, j.Provider, JsonSerializer.Deserialize<JsonElement>(j.AnalysisJson!))).ToArray(),
            mailboxLimited || incidentRows.Count > RowLimit || findingRows.Count > RowLimit || actions.Count > RowLimit || healthRows.Count > RowLimit);
    }

    private static double? Seconds(DateTimeOffset opened, DateTimeOffset? end) =>
        end is DateTimeOffset at && at >= opened ? (at - opened).TotalSeconds : null;
}
