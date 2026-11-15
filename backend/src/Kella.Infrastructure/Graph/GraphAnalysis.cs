using Kella.Core.Domain;
using Kella.Core.Graph;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Graph;

/// <summary>
/// Deterministic graph analysis (docs/GRAPH-ROADMAP.md Phase G2): blast radius, exposure, shared
/// resources, campaigns and risk scores. Every result is computed from stored relationships only, so
/// identical data gives identical output, and each result carries the edges that produced it.
/// </summary>
public sealed class GraphAnalysis(KellaDbContext db)
{
    public sealed record PathStep(string Edge, Guid From, Guid To);
    public sealed record Impact(Guid NodeId, string Type, string Key, string? Name, Guid? TenantId, IReadOnlyList<PathStep> Path);
    public sealed record SharedIp(Guid NodeId, string Ip, int Tenants, IReadOnlyList<string> OtherTenants);
    public sealed record BlastRadiusResult(Guid StartId, string StartType, string StartKey, int Depth,
        IReadOnlyList<Impact> Tenants, IReadOnlyList<Impact> Assets, IReadOnlyList<SharedIp> SharedSendingIps, bool Truncated);

    public sealed record ExposedService(string Name, string? Version, string Ports, string Exposure);
    public sealed record ExposureRow(Guid ServerNodeId, Guid ServerId, string Server, IReadOnlyList<string> PublicIps,
        IReadOnlyList<ExposedService> Services, IReadOnlyList<string> Tenants, IReadOnlyList<Guid> TenantIds,
        string Source = "agent", IReadOnlyList<string>? OpenToWorld = null);

    public sealed record SharedResource(Guid NodeId, string Type, string Key, string Name, int Tenants,
        IReadOnlyList<Guid> TenantIds, int RecentIncidents, long RecentAttacks, string? Reputation);

    public sealed record Contribution(string Factor, double Value, string Reason, IReadOnlyList<Guid> Edges);
    public sealed record RiskScore(Guid NodeId, string Type, string Key, string Name, Guid? TenantId, int Score,
        IReadOnlyList<Contribution> Contributions);

    public sealed record CampaignTarget(Guid NodeId, string Type, string Key, Guid? TenantId, string? Guard, long Count, DateTimeOffset LastSeen);
    public sealed record Campaign(Guid AttackerId, string Ip, int Tenants, int Guards, int Servers, long Attempts,
        DateTimeOffset FirstSeen, DateTimeOffset LastSeen, IReadOnlyList<CampaignTarget> Targets);

    /// <summary>Relationships that carry impact; attacker and login edges link unrelated customers and are excluded.</summary>
    public static readonly string[] ImpactEdges =
    [
        GraphTypes.Edges.HostedOn, GraphTypes.Edges.SendsViaIp, GraphTypes.Edges.OwnedBy, GraphTypes.Edges.ExposedOn,
        GraphTypes.Edges.Runs, GraphTypes.Edges.ResolvesTo, GraphTypes.Edges.RoutesTo, GraphTypes.Edges.AllowsIngress,
    ];

    /// <summary>Well-known listening ports for detected services. Kella does not collect sockets, so these are unverified.</summary>
    public static readonly IReadOnlyDictionary<string, string> ServicePorts = new Dictionary<string, string>
    {
        ["postfix"] = "25/tcp, 465/tcp, 587/tcp", ["dovecot"] = "143/tcp, 993/tcp, 110/tcp, 995/tcp",
        ["nginx"] = "80/tcp, 443/tcp", ["apache"] = "80/tcp, 443/tcp", ["caddy"] = "80/tcp, 443/tcp",
        ["asterisk"] = "5060/udp, 5061/tcp", ["freeswitch"] = "5060/udp, 5080/udp", ["kamailio"] = "5060/udp",
        ["mysql"] = "3306/tcp", ["postgresql"] = "5432/tcp", ["redis"] = "6379/tcp", ["docker"] = "2375/tcp (if enabled)",
    };

    // ---------- G2.1 blast radius ----------

    public async Task<BlastRadiusResult?> BlastRadiusAsync(GraphQueryService.Scope scope, Guid startId, int depth, CancellationToken ct)
    {
        var walk = await new GraphQueryService(db).TraverseAsync(scope, startId, depth, ct, ImpactEdges);
        if (walk is null) return null;
        var start = walk.Nodes.Single(n => n.Id == startId);
        Impact ToImpact(GraphNode n) => new(n.Id, n.Type, n.Key, n.Properties.GetValueOrDefault("name") ??
            n.Properties.GetValueOrDefault("identifier"), n.TenantId,
            walk.PathTo(n.Id).Select(e => new PathStep(e.Type, e.FromId, e.ToId)).ToList());
        var tenants = walk.Nodes.Where(n => n.Type == GraphTypes.Nodes.Tenant && n.Id != startId)
            .OrderBy(n => walk.Depth[n.Id]).ThenBy(n => n.Key).Select(ToImpact).ToList();
        var assets = walk.Nodes.Where(n => n.Id != startId && n.Type is GraphTypes.Nodes.Mailbox or GraphTypes.Nodes.Domain or
                GraphTypes.Nodes.Site or GraphTypes.Nodes.SipTrunk or GraphTypes.Nodes.Server or GraphTypes.Nodes.Container or
                GraphTypes.Nodes.CloudInstance)
            .OrderBy(n => walk.Depth[n.Id]).ThenBy(n => n.Type).ThenBy(n => n.Key).Select(ToImpact).ToList();

        // "This mailbox's sending IP serves N other customers."
        var shared = new List<SharedIp>();
        var sending = walk.Edges.Where(e => e.Type == GraphTypes.Edges.SendsViaIp && e.FromId == startId).Select(e => e.ToId).ToList();
        foreach (var ipId in sending)
        {
            var ip = walk.Nodes.Single(n => n.Id == ipId);
            var users = await SendersOfAsync(scope, ipId, ct);
            var others = users.Where(t => t != start.TenantId).ToList();
            var names = await db.GraphNodes.AsNoTracking()
                .Where(n => n.OrganizationId == scope.OrganizationId && n.Type == GraphTypes.Nodes.Tenant && n.TenantId != null &&
                    others.Contains(n.TenantId.Value))
                .Select(n => n.Properties).ToListAsync(ct);
            shared.Add(new SharedIp(ipId, ip.Key, users.Count, names.Select(p => p.GetValueOrDefault("name") ?? "").Order().ToList()));
        }
        return new BlastRadiusResult(startId, start.Type, start.Key, Math.Clamp(depth, 0, GraphQueryService.MaxDepth),
            tenants, assets, shared, walk.Truncated);
    }

    /// <summary>Customers whose mailboxes send through the IP; restricted scopes count only their own.</summary>
    private async Task<List<Guid>> SendersOfAsync(GraphQueryService.Scope scope, Guid ipId, CancellationToken ct)
    {
        var edges = db.GraphEdges.AsNoTracking().Where(e => e.OrganizationId == scope.OrganizationId &&
            e.Type == GraphTypes.Edges.SendsViaIp && e.ToId == ipId && e.TenantId != null);
        if (scope.TenantId is Guid tenant) edges = edges.Where(e => e.TenantId == tenant);
        if (scope.WorkspaceId is Guid workspace) edges = edges.Where(e => e.WorkspaceId == workspace);
        return await edges.Select(e => e.TenantId!.Value).Distinct().ToListAsync(ct);
    }

    // ---------- in-memory snapshot used by the rollups ----------

    private sealed class Snapshot
    {
        private ILookup<(Guid, string), GraphEdge>? _from;
        private ILookup<(Guid, string), GraphEdge>? _to;
        public required Dictionary<Guid, GraphNode> Nodes { get; init; }
        public required List<GraphEdge> Edges { get; init; }
        public IEnumerable<GraphEdge> From(Guid id, string type) => (_from ??= Edges.ToLookup(e => (e.FromId, e.Type)))[(id, type)];
        public IEnumerable<GraphEdge> To(Guid id, string type) => (_to ??= Edges.ToLookup(e => (e.ToId, e.Type)))[(id, type)];
    }

    private async Task<Snapshot> LoadAsync(Guid organizationId, CancellationToken ct)
    {
        var nodes = await db.GraphNodes.AsNoTracking()
            .Where(n => n.OrganizationId == organizationId && n.RemovedAt == null).ToDictionaryAsync(n => n.Id, ct);
        var edges = await db.GraphEdges.AsNoTracking().Where(e => e.OrganizationId == organizationId).ToListAsync(ct);
        return new Snapshot { Nodes = nodes, Edges = edges.Where(e => nodes.ContainsKey(e.FromId) && nodes.ContainsKey(e.ToId)).ToList() };
    }

    private static IEnumerable<string> OpenRules(Snapshot g, Guid instance) =>
        g.To(instance, GraphTypes.Edges.AllowsIngress).Select(e => g.Nodes[e.FromId].Properties.GetValueOrDefault("openToWorld"))
            .Where(v => !string.IsNullOrEmpty(v)).SelectMany(v => v!.Split(',')).Select(rule => $"{rule} open to the internet");

    private static HashSet<Guid> TenantsOnServer(Snapshot g, Guid serverNode) =>
        g.To(serverNode, GraphTypes.Edges.HostedOn).Select(e => g.Nodes[e.FromId].TenantId)
            .Where(t => t.HasValue).Select(t => t!.Value).ToHashSet();

    // ---------- G2.2 exposure ----------

    public async Task<List<ExposureRow>> ExposureAsync(Guid organizationId, CancellationToken ct)
    {
        var g = await LoadAsync(organizationId, ct);
        var serverIds = g.Nodes.Values.Where(n => n.Type == GraphTypes.Nodes.Server).Select(n => Guid.Parse(n.Key)).ToList();
        var capabilities = await db.Servers.AsNoTracking().Where(s => serverIds.Contains(s.Id))
            .ToDictionaryAsync(s => s.Id, s => s.Capabilities, ct);
        var tenantNames = g.Nodes.Values.Where(n => n.Type == GraphTypes.Nodes.Tenant && n.TenantId != null)
            .ToDictionary(n => n.TenantId!.Value, n => n.Properties.GetValueOrDefault("name") ?? n.Key);
        var rows = new List<ExposureRow>();
        foreach (var server in g.Nodes.Values.Where(n => n.Type == GraphTypes.Nodes.Server).OrderBy(n => n.Properties.GetValueOrDefault("name")))
        {
            var id = Guid.Parse(server.Key);
            var caps = capabilities.GetValueOrDefault(id) ?? [];
            var publicIps = g.From(server.Id, GraphTypes.Edges.ExposedOn).Select(e => g.Nodes[e.ToId].Key).Order().ToList();
            var services = g.From(server.Id, GraphTypes.Edges.Runs).Select(e => g.Nodes[e.ToId])
                .Where(n => n.Type == GraphTypes.Nodes.Service)
                .Select(n =>
                {
                    var name = n.Properties.GetValueOrDefault("name") ?? n.Key;
                    var ports = ServicePorts.GetValueOrDefault(name);
                    // Listening sockets are not collected: never report a service as not exposed.
                    var exposure = ports is null ? "unknown" : publicIps.Count > 0 ? "likely-exposed-unverified" : "unknown";
                    return new ExposedService(name, caps.GetValueOrDefault("version." + name), ports ?? "unknown", exposure);
                }).OrderBy(s => s.Name).ToList();
            var tenants = TenantsOnServer(g, server.Id);
            // Running on a cloud instance: its public IPs and security-group rules open to the internet apply too.
            var instances = g.From(server.Id, GraphTypes.Edges.HostedOn).Select(e => e.ToId).Where(i => g.Nodes[i].Type == GraphTypes.Nodes.CloudInstance).ToList();
            var cloudIps = instances.SelectMany(i => g.From(i, GraphTypes.Edges.ExposedOn)).Select(e => g.Nodes[e.ToId].Key);
            var open = instances.SelectMany(i => OpenRules(g, i)).Distinct().Order().ToList();
            rows.Add(new ExposureRow(server.Id, id, server.Properties.GetValueOrDefault("name") ?? server.Key,
                publicIps.Concat(cloudIps).Distinct().Order().ToList(), services,
                tenants.Select(t => tenantNames.GetValueOrDefault(t, t.ToString())).Order().ToList(), tenants.Order().ToList(),
                instances.Count > 0 ? "agent+aws" : "agent", open));
        }
        // Cloud instances without a Kella agent.
        var linked = g.Edges.Where(e => e.Type == GraphTypes.Edges.HostedOn && g.Nodes[e.FromId].Type == GraphTypes.Nodes.Server)
            .Select(e => e.ToId).ToHashSet();
        foreach (var instance in g.Nodes.Values.Where(n => n.Type == GraphTypes.Nodes.CloudInstance && !linked.Contains(n.Id))
                     .OrderBy(n => n.Properties.GetValueOrDefault("name")))
        {
            var ips = g.From(instance.Id, GraphTypes.Edges.ExposedOn).Select(e => g.Nodes[e.ToId].Key).Order().ToList();
            var behind = g.To(instance.Id, GraphTypes.Edges.RoutesTo).Select(e => g.Nodes[e.FromId])
                .Where(lb => lb.Properties.GetValueOrDefault("scheme") == "internet-facing").Select(lb => $"load balancer {lb.Properties.GetValueOrDefault("name")}");
            rows.Add(new ExposureRow(instance.Id, Guid.Empty, instance.Properties.GetValueOrDefault("name") ?? instance.Key, ips, [], [], [], "aws",
                OpenRules(g, instance.Id).Concat(behind).Distinct().Order().ToList()));
        }
        return rows;
    }

    // ---------- G2.3 shared resources ----------

    public async Task<List<SharedResource>> SharedResourcesAsync(Guid organizationId, DateTimeOffset now, CancellationToken ct)
    {
        var g = await LoadAsync(organizationId, ct);
        var since = now.AddDays(-30);
        var incidents = await db.Incidents.AsNoTracking().Where(i => i.OrganizationId == organizationId && i.OpenedAt >= since && i.ServerId != null)
            .GroupBy(i => i.ServerId!.Value).Select(x => new { Server = x.Key, Count = x.Count() }).ToDictionaryAsync(x => x.Server, x => x.Count, ct);
        var reputation = await db.IpReputations.AsNoTracking().Where(r => r.OrganizationId == organizationId)
            .ToDictionaryAsync(r => r.Ip, r => r.Listed ? $"listed ({r.ReturnCode})" : "not listed", ct);
        var attackCutoff = now.AddDays(-7);
        long AttacksOn(IEnumerable<Guid> targets) => targets.Sum(t =>
            g.From(t, GraphTypes.Edges.AttackedBy).Where(e => e.LastSeen >= attackCutoff).Sum(e => e.Count));

        var result = new List<SharedResource>();
        foreach (var server in g.Nodes.Values.Where(n => n.Type == GraphTypes.Nodes.Server))
        {
            var tenants = TenantsOnServer(g, server.Id);
            var hosted = g.To(server.Id, GraphTypes.Edges.HostedOn).Select(e => e.FromId).Append(server.Id);
            result.Add(new SharedResource(server.Id, server.Type, server.Key, server.Properties.GetValueOrDefault("name") ?? server.Key,
                tenants.Count, tenants.Order().ToList(), incidents.GetValueOrDefault(Guid.Parse(server.Key)), AttacksOn(hosted), null));
        }
        foreach (var ip in g.Nodes.Values.Where(n => n.Type == GraphTypes.Nodes.IpAddress && n.Origin == GraphWriter.Inventory))
        {
            var servers = g.To(ip.Id, GraphTypes.Edges.SendsViaIp).Concat(g.To(ip.Id, GraphTypes.Edges.ExposedOn))
                .Select(e => g.Nodes[e.FromId]).Where(n => n.Type == GraphTypes.Nodes.Server).Select(n => n.Id).Distinct().ToList();
            var tenants = g.To(ip.Id, GraphTypes.Edges.SendsViaIp).Select(e => g.Nodes[e.FromId].TenantId)
                .Concat(servers.SelectMany(s => TenantsOnServer(g, s)).Select(t => (Guid?)t))
                .Where(t => t.HasValue).Select(t => t!.Value).ToHashSet();
            var serverIncidents = servers.Sum(s => incidents.GetValueOrDefault(Guid.Parse(g.Nodes[s].Key)));
            var hosted = servers.SelectMany(s => g.To(s, GraphTypes.Edges.HostedOn).Select(e => e.FromId).Append(s));
            result.Add(new SharedResource(ip.Id, ip.Type, ip.Key, ip.Key, tenants.Count, tenants.Order().ToList(), serverIncidents,
                AttacksOn(hosted), reputation.GetValueOrDefault(ip.Key) ?? "not checked"));
        }
        return result.OrderByDescending(r => r.Tenants).ThenByDescending(r => r.RecentIncidents).ThenByDescending(r => r.RecentAttacks)
            .ThenBy(r => r.Type).ThenBy(r => r.Key).ToList();
    }

    /// <summary>The incident-detail impact line, e.g. "1 of 412 customers on mail-01 affected; sending IP 203.0.113.11 not listed".</summary>
    public async Task<string?> ImpactLineAsync(Incident incident, CancellationToken ct)
    {
        if (incident.ServerId is not Guid serverId) return null;
        var server = await db.GraphNodes.AsNoTracking().SingleOrDefaultAsync(n => n.OrganizationId == incident.OrganizationId &&
            n.Type == GraphTypes.Nodes.Server && n.Key == serverId.ToString("D"), ct);
        if (server is null) return null;
        var hosted = await db.GraphEdges.AsNoTracking().Where(e => e.OrganizationId == incident.OrganizationId &&
            e.Type == GraphTypes.Edges.HostedOn && e.ToId == server.Id && e.TenantId != null)
            .Select(e => e.TenantId!.Value).Distinct().CountAsync(ct);
        var name = server.Properties.GetValueOrDefault("name") ?? server.Key;
        var line = incident.TenantId is null
            ? $"Server-level incident; {hosted} customers are hosted on {name}"
            : $"1 of {Math.Max(hosted, 1)} customers on {name} affected";
        var sendingIds = await db.GraphEdges.AsNoTracking().Where(e => e.OrganizationId == incident.OrganizationId &&
            e.Type == GraphTypes.Edges.SendsViaIp && e.FromId == server.Id).Select(e => e.ToId).ToListAsync(ct);
        var ips = await db.GraphNodes.AsNoTracking().Where(n => sendingIds.Contains(n.Id)).Select(n => n.Key).ToListAsync(ct);
        foreach (var ip in ips.Order())
        {
            var reputation = await db.IpReputations.AsNoTracking()
                .SingleOrDefaultAsync(r => r.OrganizationId == incident.OrganizationId && r.Ip == ip, ct);
            line += reputation is null ? $"; shared sending IP {ip} not yet checked"
                : reputation.Listed ? $"; shared sending IP {ip} is listed ({reputation.ReturnCode})"
                : $"; shared sending IP {ip} still clean";
        }
        return line;
    }

    // ---------- G2.4 campaigns ----------

    public async Task<List<Campaign>> CampaignsAsync(Guid organizationId, DateTimeOffset now, TimeSpan window, CancellationToken ct)
    {
        var since = now - window;
        var attacks = await db.GraphEdges.AsNoTracking().Where(e => e.OrganizationId == organizationId &&
            e.Type == GraphTypes.Edges.AttackedBy && e.LastSeen >= since).ToListAsync(ct);
        var ids = attacks.SelectMany(e => new[] { e.FromId, e.ToId }).Distinct().ToList();
        var nodes = await db.GraphNodes.AsNoTracking().Where(n => ids.Contains(n.Id) && n.RemovedAt == null).ToDictionaryAsync(n => n.Id, ct);
        var hostedOn = await db.GraphEdges.AsNoTracking().Where(e => e.OrganizationId == organizationId &&
            e.Type == GraphTypes.Edges.HostedOn && ids.Contains(e.FromId)).ToListAsync(ct);
        var campaigns = new List<Campaign>();
        foreach (var group in attacks.Where(e => nodes.ContainsKey(e.FromId) && nodes.ContainsKey(e.ToId)).GroupBy(e => e.ToId))
        {
            var targets = group.Select(e => new CampaignTarget(e.FromId, nodes[e.FromId].Type, nodes[e.FromId].Key, e.TenantId,
                e.Properties.GetValueOrDefault("guard"), e.Count, e.LastSeen)).OrderBy(t => t.Type).ThenBy(t => t.Key).ToList();
            var tenants = targets.Where(t => t.TenantId.HasValue).Select(t => t.TenantId).Distinct().Count();
            var guards = targets.Select(t => t.Guard).Where(g => g is not null).Distinct().Count();
            var servers = targets.Select(t => t.Type == GraphTypes.Nodes.Server ? t.NodeId
                : hostedOn.FirstOrDefault(h => h.FromId == t.NodeId)?.ToId).Where(s => s.HasValue).Distinct().Count();
            if (tenants < 2 && guards < 2 && servers < 3) continue;
            campaigns.Add(new Campaign(group.Key, nodes[group.Key].Key, tenants, guards, servers, group.Sum(e => e.Count),
                group.Min(e => e.FirstSeen), group.Max(e => e.LastSeen), targets));
        }
        return campaigns.OrderByDescending(c => c.Tenants).ThenByDescending(c => c.Attempts).ThenBy(c => c.Ip).ToList();
    }

    // ---------- G2.5 risk scores ----------

    /// <summary>
    /// score = 10 × exposure × blast × attack × vulnerability, capped at 100, where
    /// exposure = 1 + 0.5 per likely-exposed service (+1 with no public IP data only if services are unknown),
    /// blast = 1 + log2(1 + customers sharing the server or its sending IPs),
    /// attack = 1 + log10(1 + attempts in 7 days) + 0.5 per incident in 30 days,
    /// vulnerability = 1 + 0.5 per critical and 0.2 per high open vulnerability reachable on the server (G4.2).
    /// A customer's score is the highest score of the servers hosting its assets, with its own attack factor.
    /// </summary>
    public async Task<List<RiskScore>> RiskScoresAsync(Guid organizationId, DateTimeOffset now, CancellationToken ct)
    {
        var g = await LoadAsync(organizationId, ct);
        var exposure = (await ExposureAsync(organizationId, ct)).ToDictionary(r => r.ServerNodeId);
        var shared = (await SharedResourcesAsync(organizationId, now, ct)).ToDictionary(r => r.NodeId);
        var attackCutoff = now.AddDays(-7);
        var scores = new List<RiskScore>();
        var serverScores = new Dictionary<Guid, RiskScore>();
        foreach (var server in g.Nodes.Values.Where(n => n.Type == GraphTypes.Nodes.Server))
        {
            var contributions = new List<Contribution>();
            var exposed = exposure.TryGetValue(server.Id, out var row) ? row.Services.Count(s => s.Exposure == "likely-exposed-unverified") : 0;
            var sensitive = row?.OpenToWorld?.Count(rule => GraphCloudPorts.IsSensitive(rule)) ?? 0;
            var e = 1 + 0.5 * exposed + 0.5 * sensitive;
            contributions.Add(new("exposure", e, $"{exposed} likely internet-facing services (ports not verified), {sensitive} sensitive ports open to the internet in AWS security groups",
                g.From(server.Id, GraphTypes.Edges.ExposedOn).Concat(g.From(server.Id, GraphTypes.Edges.Runs)).Select(x => x.Id).ToList()));
            var ipShares = g.From(server.Id, GraphTypes.Edges.SendsViaIp).Select(x => shared.GetValueOrDefault(x.ToId)?.Tenants ?? 0);
            var sharing = Math.Max(shared.GetValueOrDefault(server.Id)?.Tenants ?? 0, ipShares.DefaultIfEmpty(0).Max());
            var b = 1 + Math.Log2(1 + sharing);
            contributions.Add(new("blast", b, $"{sharing} customers share this server or its sending IP",
                g.To(server.Id, GraphTypes.Edges.HostedOn).Select(x => x.Id).ToList()));
            var hosted = g.To(server.Id, GraphTypes.Edges.HostedOn).Select(x => x.FromId).Append(server.Id).ToList();
            var attackEdges = hosted.SelectMany(t => g.From(t, GraphTypes.Edges.AttackedBy)).Where(x => x.LastSeen >= attackCutoff).ToList();
            var attempts = attackEdges.Sum(x => x.Count);
            var incidents = shared.GetValueOrDefault(server.Id)?.RecentIncidents ?? 0;
            var a = 1 + Math.Log10(1 + attempts) + 0.5 * incidents;
            contributions.Add(new("attack", a, $"{attempts} attack attempts in 7 days, {incidents} incidents in 30 days",
                attackEdges.Select(x => x.Id).ToList()));
            var vulnEdges = g.To(server.Id, GraphTypes.Edges.HostedOn).Where(x => g.Nodes[x.FromId].Type == GraphTypes.Nodes.Container)
                .SelectMany(x => g.From(x.FromId, GraphTypes.Edges.HasVuln))
                .Concat(g.From(server.Id, GraphTypes.Edges.Runs).SelectMany(x => g.From(x.ToId, GraphTypes.Edges.HasVuln)))
                .Where(x => x.Properties.GetValueOrDefault("state") != "fixed-verified").ToList();
            var critical = vulnEdges.Count(x => g.Nodes[x.ToId].Properties.GetValueOrDefault("severity") == "critical");
            var high = vulnEdges.Count(x => g.Nodes[x.ToId].Properties.GetValueOrDefault("severity") == "high");
            var v = 1 + 0.5 * critical + 0.2 * high;
            contributions.Add(new("vulnerability", v, $"{critical} critical and {high} high open vulnerabilities", vulnEdges.Select(x => x.Id).ToList()));
            var score = new RiskScore(server.Id, server.Type, server.Key, server.Properties.GetValueOrDefault("name") ?? server.Key, null,
                (int)Math.Min(100, Math.Round(10 * e * b * a * v)), contributions);
            serverScores[server.Id] = score;
            scores.Add(score);
        }
        foreach (var tenant in g.Nodes.Values.Where(n => n.Type == GraphTypes.Nodes.Tenant && n.TenantId != null))
        {
            var assets = g.To(tenant.Id, GraphTypes.Edges.OwnedBy).Select(x => x.FromId).ToList();
            var servers = assets.SelectMany(asset => g.From(asset, GraphTypes.Edges.HostedOn)).Select(x => x.ToId)
                .Where(serverScores.ContainsKey).Distinct().ToList();
            var worst = servers.Select(s => serverScores[s]).OrderByDescending(s => s.Score).FirstOrDefault();
            var attackEdges = assets.SelectMany(asset => g.From(asset, GraphTypes.Edges.AttackedBy)).Where(x => x.LastSeen >= attackCutoff).ToList();
            var own = 1 + Math.Log10(1 + attackEdges.Sum(x => x.Count));
            var contributions = new List<Contribution>
            {
                new("hosting", worst?.Score ?? 0, worst is null ? "no hosted assets" : $"highest-risk server {worst.Name}",
                    servers.Count == 0 ? [] : [worst!.NodeId]),
                new("own-attacks", own, $"{attackEdges.Sum(x => x.Count)} attack attempts on this customer's assets in 7 days",
                    attackEdges.Select(x => x.Id).ToList()),
            };
            scores.Add(new RiskScore(tenant.Id, tenant.Type, tenant.Key, tenant.Properties.GetValueOrDefault("name") ?? tenant.Key,
                tenant.TenantId, (int)Math.Min(100, Math.Round((worst?.Score ?? 0) * own)), contributions));
        }
        return scores.OrderByDescending(s => s.Score).ThenBy(s => s.Type).ThenBy(s => s.Key).ToList();
    }
}

/// <summary>Recognizes sensitive ports in security-group rule labels such as "22/tcp" or "3300-3400/tcp".</summary>
public static class GraphCloudPorts
{
    public static bool IsSensitive(string rule)
    {
        var spec = rule.Split(' ')[0];
        if (spec == "all") return true;
        var range = spec.Split('/')[0].Split('-');
        return int.TryParse(range[0], out var from) && int.TryParse(range[^1], out var to) &&
            Aws.GraphCloud.SensitivePorts.Any(p => p >= from && p <= to);
    }
}
