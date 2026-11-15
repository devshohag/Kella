using Kella.Core.Domain;
using Kella.Core.Graph;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Graph;

/// <summary>
/// Vulnerability prioritization and remediation tracking over the graph (G4.2, G4.3).
/// priority = severity weight × reachability × (1 + customers on the host), where severity weights are
/// critical 10, high 5, medium 2, low/unknown 1 and reachability is 3 for a container with published
/// ports on a host with a public IP (agent or cloud), 1.5 for published ports without a known public IP,
/// and 1 otherwise. Each row carries its evidence path.
/// </summary>
public sealed class GraphVulnerabilities(KellaDbContext db)
{
    public const string Open = "open";
    public const string Acknowledged = "acknowledged";
    public const string FixedVerified = "fixed-verified";
    /// <summary>A finding not re-reported by a scan that finished this long after it was last seen is fixed.</summary>
    public static readonly TimeSpan FixMargin = TimeSpan.FromMinutes(30);

    public sealed record Priority(Guid EdgeId, string Advisory, string Package, string Severity, string Installed, string? Fixed,
        string Container, Guid ContainerNodeId, string Server, Guid ServerNodeId, string Reachability, IReadOnlyList<string> PublicIps,
        int Customers, double Score, string State, IReadOnlyList<Guid> Path, string? ScannerStatus);

    public static double SeverityWeight(string severity) => severity switch
    {
        "critical" => 10, "high" => 5, "medium" => 2, _ => 1,
    };

    public async Task<List<Priority>> PrioritiesAsync(Guid organizationId, bool includeFixed, CancellationToken ct)
    {
        var vulnEdges = await db.GraphEdges.AsNoTracking().Where(e => e.OrganizationId == organizationId && e.Type == GraphTypes.Edges.HasVuln)
            .ToListAsync(ct);
        if (vulnEdges.Count == 0) return [];
        var ids = vulnEdges.SelectMany(e => new[] { e.FromId, e.ToId }).Distinct().ToList();
        var nodes = await db.GraphNodes.AsNoTracking().Where(n => ids.Contains(n.Id) && n.RemovedAt == null).ToDictionaryAsync(n => n.Id, ct);
        var containers = nodes.Keys.ToList();
        var hosting = await db.GraphEdges.AsNoTracking().Where(e => e.OrganizationId == organizationId && e.Type == GraphTypes.Edges.HostedOn &&
            containers.Contains(e.FromId)).ToListAsync(ct);
        var serverIds = hosting.Select(e => e.ToId).Distinct().ToList();
        var servers = await db.GraphNodes.AsNoTracking().Where(n => serverIds.Contains(n.Id)).ToDictionaryAsync(n => n.Id, ct);
        var serverEdges = await db.GraphEdges.AsNoTracking().Where(e => e.OrganizationId == organizationId &&
            (serverIds.Contains(e.FromId) || serverIds.Contains(e.ToId)) &&
            (e.Type == GraphTypes.Edges.ExposedOn || e.Type == GraphTypes.Edges.HostedOn)).ToListAsync(ct);
        // Public IPs: the server's own, or those of the cloud instance it runs on.
        var instanceIds = serverEdges.Where(e => e.Type == GraphTypes.Edges.HostedOn && serverIds.Contains(e.FromId)).Select(e => e.ToId).ToList();
        var instanceIps = await db.GraphEdges.AsNoTracking().Where(e => e.OrganizationId == organizationId && e.Type == GraphTypes.Edges.ExposedOn &&
            instanceIds.Contains(e.FromId)).ToListAsync(ct);
        var ipIds = serverEdges.Where(e => e.Type == GraphTypes.Edges.ExposedOn).Select(e => e.ToId).Concat(instanceIps.Select(e => e.ToId)).ToList();
        var ips = await db.GraphNodes.AsNoTracking().Where(n => ipIds.Contains(n.Id)).ToDictionaryAsync(n => n.Id, n => n.Key, ct);

        var rows = new List<Priority>();
        foreach (var edge in vulnEdges)
        {
            if (!nodes.TryGetValue(edge.FromId, out var container) || !nodes.TryGetValue(edge.ToId, out var vuln)) continue;
            var state = edge.Properties.GetValueOrDefault("state") ?? Open;
            if (state == FixedVerified && !includeFixed) continue;
            var host = hosting.FirstOrDefault(h => h.FromId == container.Id);
            if (host is null || !servers.TryGetValue(host.ToId, out var server)) continue;
            var path = new List<Guid> { vuln.Id, edge.Id, container.Id, host.Id, server.Id };
            var publicIps = new List<string>();
            foreach (var exposed in serverEdges.Where(e => e.Type == GraphTypes.Edges.ExposedOn && e.FromId == server.Id))
            {
                publicIps.Add(ips.GetValueOrDefault(exposed.ToId) ?? "");
                path.Add(exposed.Id);
            }
            foreach (var onInstance in serverEdges.Where(e => e.Type == GraphTypes.Edges.HostedOn && e.FromId == server.Id))
                foreach (var exposed in instanceIps.Where(e => e.FromId == onInstance.ToId))
                {
                    publicIps.Add(ips.GetValueOrDefault(exposed.ToId) ?? "");
                    path.Add(onInstance.Id);
                    path.Add(exposed.Id);
                }
            var published = !string.IsNullOrEmpty(container.Properties.GetValueOrDefault("ports")) ||
                container.Properties.GetValueOrDefault("broadPorts") == "true" || container.Properties.GetValueOrDefault("hostNetwork") == "true";
            var (reachability, factor) = published && publicIps.Count > 0 ? ("internet-reachable", 3.0)
                : published ? ("published-ports, no public IP known", 1.5) : ("not published", 1.0);
            var customers = serverEdges.Where(e => e.Type == GraphTypes.Edges.HostedOn && e.ToId == server.Id && e.TenantId != null)
                .Select(e => e.TenantId).Distinct().Count();
            var severity = vuln.Properties.GetValueOrDefault("severity") ?? "unknown";
            var score = Math.Round(SeverityWeight(severity) * factor * (1 + customers), 1);
            if (state == FixedVerified) score = 0;
            rows.Add(new Priority(edge.Id, vuln.Properties.GetValueOrDefault("advisory") ?? vuln.Key, vuln.Properties.GetValueOrDefault("package") ?? "",
                severity, edge.Properties.GetValueOrDefault("installed") ?? "", NullIfEmpty(edge.Properties.GetValueOrDefault("fixed")),
                container.Properties.GetValueOrDefault("name") ?? container.Key, container.Id, server.Properties.GetValueOrDefault("name") ?? server.Key,
                server.Id, reachability, publicIps.Distinct().Order().ToList(), customers, score, state, path,
                server.Properties.GetValueOrDefault("scanner.trivy")));
        }
        return rows.OrderByDescending(r => r.Score).ThenBy(r => r.Advisory).ThenBy(r => r.Container).ToList();
    }

    /// <summary>Marks findings fixed when a later scan of the same image digest did not report them again.</summary>
    public async Task<int> VerifyFixesAsync(Guid organizationId, DateTimeOffset now, CancellationToken ct)
    {
        var edges = await db.GraphEdges.Where(e => e.OrganizationId == organizationId && e.Type == GraphTypes.Edges.HasVuln).ToListAsync(ct);
        var containerIds = edges.Select(e => e.FromId).Distinct().ToList();
        var containers = await db.GraphNodes.AsNoTracking().Where(n => containerIds.Contains(n.Id)).ToDictionaryAsync(n => n.Id, ct);
        var fixedCount = 0;
        foreach (var edge in edges)
        {
            if (edge.Properties.GetValueOrDefault("state") == FixedVerified || !containers.TryGetValue(edge.FromId, out var container)) continue;
            if (!DateTimeOffset.TryParse(container.Properties.GetValueOrDefault("scannedAt"), out var scanned)) continue;
            if (scanned - edge.LastSeen < FixMargin) continue;
            edge.Properties = new(edge.Properties) { ["state"] = FixedVerified, ["verifiedAt"] = now.ToString("O") };
            fixedCount++;
        }
        return fixedCount;
    }

    private static string? NullIfEmpty(string? value) => string.IsNullOrEmpty(value) ? null : value;
}
