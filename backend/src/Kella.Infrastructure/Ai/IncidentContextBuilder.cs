using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Kella.Core;
using Kella.Core.Actions;
using Kella.Core.Ai;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Ai;

public sealed record IncidentContextScope(Guid OrganizationId, Guid? WorkspaceId = null, Guid? TenantId = null);

public sealed record IncidentEvidence(string Reference, Guid Id, DateTimeOffset At, string Code, Severity Severity,
    IReadOnlyDictionary<string, object> Facts);

public sealed record IncidentContext(int ContextVersion, Guid IncidentId, int Number, string Type, Severity Severity,
    IncidentStatus Status, DateTimeOffset OpenedAt, DateTimeOffset? AcknowledgedAt, DateTimeOffset? ContainedAt,
    DateTimeOffset? ResolvedAt, Guid? WorkspaceId, Guid? TenantId, Guid? ServerId, IncidentServerFacts? Server,
    IReadOnlyList<IncidentEvidence> Evidence, IReadOnlyList<IncidentActionFact> Actions)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() },
    };

    public string ToProviderJson() => JsonSerializer.Serialize(this, Json);
}

public sealed record IncidentServerFacts(ServerStatus Status, int CpuCount, int RamMb, DateTimeOffset? LastHeartbeatAt);
public sealed record IncidentActionFact(string Reference, Guid Id, string Kind, ActionStatus Outcome,
    DateTimeOffset RequestedAt, DateTimeOffset? ExecutedAt);

public sealed partial class IncidentContextBuilder(KellaDbContext db, IOrgContext current)
{
    public const int Version = 1;
    private const int EvidenceLimit = 50;
    private static readonly string[] NumericKeys =
    [
        "failures", "count", "attempts", "requests", "rpm", "rps", "rate", "baseline", "queueSize",
        "messages", "distinctIps", "distinctAccounts", "cpuPct", "memPct", "diskPct", "durationSec",
        "connections", "maxConnections", "critical", "high", "replicas", "readyReplicas",
    ];
    private static readonly HashSet<string> EventCodes = typeof(EventTypes).GetFields()
        .Where(f => f.IsLiteral && f.FieldType == typeof(string))
        .Select(f => (string)f.GetRawConstantValue()!).ToHashSet(StringComparer.Ordinal);

    [GeneratedRegex(@"^[a-z][a-z0-9_]{0,25}(\.[a-z][a-z0-9_]{0,35}){0,3}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeCode();

    public async Task<IncidentContext?> BuildAsync(Guid id, IncidentContextScope scope, CancellationToken ct)
    {
        if (current.OrganizationId != scope.OrganizationId) return null;
        var incident = await db.Incidents.AsNoTracking().SingleOrDefaultAsync(i => i.Id == id &&
            i.OrganizationId == scope.OrganizationId &&
            (!scope.WorkspaceId.HasValue || i.WorkspaceId == scope.WorkspaceId) &&
            (!scope.TenantId.HasValue || i.TenantId == scope.TenantId), ct);
        if (incident is null) return null;

        var findings = await db.Findings.AsNoTracking()
            .Where(f => f.IncidentId == id && f.ServerId == incident.ServerId && f.TenantId == incident.TenantId &&
                f.WorkspaceId == incident.WorkspaceId)
            .OrderByDescending(f => f.LastSeen).ThenByDescending(f => f.Id).Take(EvidenceLimit)
            .Select(f => new { f.Id, f.LastSeen, f.RuleCode, f.Severity, f.Evidence }).ToListAsync(ct);
        var evidence = findings.Select(f => new IncidentEvidence($"finding:{f.Id:D}", f.Id, f.LastSeen,
            Code(f.RuleCode), f.Severity, Facts(f.Evidence))).ToList();
        var type = Code(incident.Type);
        IncidentServerFacts? server = null;
        if (incident.ServerId is Guid serverId)
        {
            if (!scope.WorkspaceId.HasValue && !scope.TenantId.HasValue)
                server = await db.Servers.AsNoTracking().Where(s => s.Id == serverId)
                    .Select(s => new IncidentServerFacts(s.Status, s.CpuCount, s.RamMb, s.LastHeartbeatAt)).SingleOrDefaultAsync(ct);

            var eventPrefix = type.Split('.')[0] + ".";
            var from = incident.OpenedAt.AddMinutes(-30);
            var until = incident.ResolvedAt ?? DateTimeOffset.UtcNow;
            if (evidence.Count < EvidenceLimit)
            {
                var matchingCodes = EventCodes.Where(code => code.StartsWith(eventPrefix, StringComparison.Ordinal)).ToArray();
                var events = db.Events.AsNoTracking().Where(e => e.ServerId == serverId && e.TenantId == incident.TenantId &&
                    e.WorkspaceId == incident.WorkspaceId && e.Ts >= from && e.Ts <= until && matchingCodes.Contains(e.Type));
                var suffix = incident.Type.Split(':', 2);
                if (suffix.Length == 2 && Guid.TryParse(suffix[1], out var assetId))
                    events = events.Where(e => e.AssetId == assetId);
                var rows = await events.OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id)
                    .Take(EvidenceLimit - evidence.Count)
                    .Select(e => new { e.Id, e.Ts, e.Type, e.Severity, e.Attrs, e.SourceIp }).ToListAsync(ct);
                evidence.AddRange(rows.Select(e => new IncidentEvidence($"event:{e.Id:D}", e.Id, e.Ts, e.Type, e.Severity,
                    Facts(e.Attrs, e.SourceIp))));
            }
        }

        var actionRows = await db.Actions.AsNoTracking().Where(a => a.IncidentId == id && a.ServerId == incident.ServerId)
            .OrderByDescending(a => a.CreatedAt).ThenByDescending(a => a.Id).Take(30)
            .Select(a => new { a.Id, a.Kind, a.Status, a.CreatedAt, a.ExecutedAt }).ToListAsync(ct);
        var actions = actionRows.Select(a => new IncidentActionFact($"action:{a.Id:D}", a.Id,
            ActionKinds.All.Contains(a.Kind) ? a.Kind : "unknown", a.Status, a.CreatedAt, a.ExecutedAt)).ToArray();
        return new IncidentContext(Version, id, incident.Number, type, incident.Severity, incident.Status,
            incident.OpenedAt, incident.AcknowledgedAt, incident.ContainedAt, incident.ResolvedAt, incident.WorkspaceId,
            incident.TenantId, incident.ServerId, server,
            evidence.OrderBy(e => e.At).ThenBy(e => e.Reference, StringComparer.Ordinal).ToArray(), actions);
    }

    private static string Code(string value)
    {
        var code = value.Split(':', 2)[0];
        return code.Length <= 120 && SafeCode().IsMatch(code) ? Redactor.Redact(code) : "unknown";
    }

    private static Dictionary<string, object> Facts(Dictionary<string, string> values, string? sourceIp = null)
    {
        var facts = new Dictionary<string, object>();
        foreach (var key in NumericKeys)
            if (values.TryGetValue(key, out var value) && value.Length <= 20 &&
                double.TryParse(value, NumberStyles.AllowDecimalPoint | NumberStyles.AllowLeadingSign,
                    CultureInfo.InvariantCulture, out var number) && double.IsFinite(number) && Math.Abs(number) <= 1_000_000_000)
                facts[key] = number;

        if (IPAddress.TryParse(sourceIp ?? values.GetValueOrDefault("sourceIp"), out var ip) &&
            (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6 || ip.ScopeId == 0))
            facts["sourceIp"] = ip.ToString();
        return facts;
    }
}
