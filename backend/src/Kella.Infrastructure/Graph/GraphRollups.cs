using System.Diagnostics;
using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Graph;
using Kella.Core.Rules;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Graph;

/// <summary>
/// Materializes expensive analysis results with a freshness timestamp (G2.7) and evaluates the
/// graph rules (G2.4 campaigns, G2.6 combinations). Findings are returned to the caller, which
/// persists them through the normal rule → finding → incident pipeline.
/// </summary>
public static class GraphRollups
{
    public const string Exposure = "exposure";
    public const string Shared = "shared";
    public const string Risk = "risk";
    public const string Campaigns = "campaigns";
    private const string Emitted = "emitted";
    public static readonly TimeSpan CampaignWindow = TimeSpan.FromHours(24);
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly string[] VoiceServices = ["asterisk", "freeswitch", "kamailio"];

    public sealed record GraphFinding(KellaEvent Event, RuleMatch Match);

    public static async Task ComputeAsync(KellaDbContext db, Guid organizationId, DateTimeOffset now, CancellationToken ct)
    {
        var analysis = new GraphAnalysis(db);
        await StoreAsync(db, organizationId, Exposure, now, () => analysis.ExposureAsync(organizationId, ct), ct);
        await StoreAsync(db, organizationId, Shared, now, () => analysis.SharedResourcesAsync(organizationId, now, ct), ct);
        await StoreAsync(db, organizationId, Risk, now, () => analysis.RiskScoresAsync(organizationId, now, ct), ct);
        await StoreAsync(db, organizationId, Campaigns, now, () => analysis.CampaignsAsync(organizationId, now, CampaignWindow, ct), ct);
    }

    private static async Task StoreAsync<T>(KellaDbContext db, Guid organizationId, string kind, DateTimeOffset now,
        Func<Task<T>> compute, CancellationToken ct)
    {
        var watch = Stopwatch.StartNew();
        var json = JsonSerializer.Serialize(await compute(), Json);
        var row = await db.GraphRollups.SingleOrDefaultAsync(r => r.OrganizationId == organizationId && r.Kind == kind, ct);
        if (row is null) db.GraphRollups.Add(row = new GraphRollup { OrganizationId = organizationId, Kind = kind, Json = json });
        row.Json = json;
        row.ComputedAt = now;
        row.DurationMs = (int)watch.ElapsedMilliseconds;
    }

    public static async Task<(T? Value, GraphRollup? Row)> ReadAsync<T>(KellaDbContext db, Guid organizationId, string kind, CancellationToken ct)
    {
        var row = await db.GraphRollups.AsNoTracking().SingleOrDefaultAsync(r => r.OrganizationId == organizationId && r.Kind == kind, ct);
        return row is null ? (default, null) : (JsonSerializer.Deserialize<T>(row.Json, Json), row);
    }

    /// <summary>
    /// Evaluates campaign and combination rules. A finding is emitted once per subject and grows again
    /// only when its evidence grows (more customers, guards or servers), so a ten-minute schedule does
    /// not repeat the same alert.
    /// </summary>
    public static async Task<List<GraphFinding>> EvaluateRulesAsync(KellaDbContext db, Organization organization, DateTimeOffset now,
        CancellationToken ct)
    {
        var findings = new List<GraphFinding>();
        var org = organization.Id;
        var emittedRow = await db.GraphRollups.SingleOrDefaultAsync(r => r.OrganizationId == org && r.Kind == Emitted, ct);
        var emitted = emittedRow is null ? new Dictionary<string, string>()
            : JsonSerializer.Deserialize<Dictionary<string, string>>(emittedRow.Json, Json) ?? [];
        bool Fresh(string subject, string signature)
        {
            if (emitted.GetValueOrDefault(subject) == signature) return false;
            emitted[subject] = signature;
            return true;
        }
        bool Enabled(string code, Guid? tenant) =>
            RulePolicy.Resolve(organization.Settings, code, null, tenant) != RulePolicy.Disabled;
        async Task<Guid?> ServerOf(Guid nodeId)
        {
            var node = await db.GraphNodes.AsNoTracking().SingleAsync(n => n.Id == nodeId, ct);
            if (node.Type == GraphTypes.Nodes.Server) return Guid.Parse(node.Key);
            var hosted = await db.GraphEdges.AsNoTracking().Where(e => e.OrganizationId == org && e.FromId == nodeId &&
                e.Type == GraphTypes.Edges.HostedOn).Select(e => e.ToId).FirstOrDefaultAsync(ct);
            if (hosted == Guid.Empty) return null;
            var server = await db.GraphNodes.AsNoTracking().SingleAsync(n => n.Id == hosted, ct);
            return server.Type == GraphTypes.Nodes.Server ? Guid.Parse(server.Key) : null;
        }
        KellaEvent Event(Guid server, Guid? tenant, string? sourceIp) => new()
        {
            OrganizationId = org, ServerId = server, TenantId = tenant, Ts = now, Module = "server",
            Type = "graph.analysis", SourceIp = sourceIp,
        };

        // G2.4: one attacker against several customers, guards or servers.
        if (Enabled(GraphRule.Campaign, null))
            foreach (var campaign in await new GraphAnalysis(db).CampaignsAsync(org, now, CampaignWindow, ct))
            {
                if (!Fresh($"{GraphRule.Campaign}:{campaign.Ip}", $"{campaign.Tenants}:{campaign.Guards}:{campaign.Servers}")) continue;
                var servers = new List<Guid>();
                foreach (var target in campaign.Targets)
                    if (await ServerOf(target.NodeId) is Guid s && !servers.Contains(s)) servers.Add(s);
                if (servers.Count == 0) continue;
                var since = now - CampaignWindow;
                var related = await db.Incidents.AsNoTracking().Where(i => i.OrganizationId == org && i.ServerId != null &&
                        servers.Contains(i.ServerId.Value) && i.OpenedAt >= since && i.Type != GraphRule.Campaign)
                    .OrderBy(i => i.Number).Select(i => i.Number).Take(20).ToListAsync(ct);
                findings.Add(new(Event(servers[0], null, campaign.Ip), new RuleMatch(GraphRule.Campaign, Severity.Warning,
                    $"Attack campaign from {campaign.Ip}",
                    $"{campaign.Ip} attacked {campaign.Targets.Count} targets across {campaign.Tenants} customers, {campaign.Guards} guards and " +
                    $"{campaign.Servers} servers in 24 hours ({campaign.Attempts} attempts).",
                    new Dictionary<string, string>
                    {
                        ["ip"] = campaign.Ip, ["attackerNode"] = campaign.AttackerId.ToString(),
                        ["customers"] = campaign.Tenants.ToString(), ["guards"] = campaign.Guards.ToString(),
                        ["servers"] = campaign.Servers.ToString(), ["attempts"] = campaign.Attempts.ToString(),
                        ["targets"] = string.Join(",", campaign.Targets.Select(t => t.Key)),
                        ["relatedIncidents"] = string.Join(",", related),
                    }, [], IncidentKey: $"{GraphRule.Campaign}:{campaign.Ip}")));
            }

        var cutoff = now.AddHours(-24);
        var attacks = await db.GraphEdges.AsNoTracking().Where(e => e.OrganizationId == org &&
            e.Type == GraphTypes.Edges.AttackedBy && e.LastSeen >= cutoff).ToListAsync(ct);

        // G2.6: exposed PBX with unrestricted dialing under SIP attack.
        var trunks = await db.GraphNodes.AsNoTracking().Where(n => n.OrganizationId == org && n.Type == GraphTypes.Nodes.SipTrunk &&
            n.RemovedAt == null).ToListAsync(ct);
        foreach (var trunk in trunks)
        {
            if (!Enabled(GraphRule.SipExposedUnderAttack, trunk.TenantId)) continue;
            var serverNode = await db.GraphEdges.AsNoTracking().Where(e => e.FromId == trunk.Id && e.Type == GraphTypes.Edges.HostedOn)
                .Select(e => e.ToId).FirstOrDefaultAsync(ct);
            if (serverNode == Guid.Empty) continue;
            var services = await db.GraphEdges.AsNoTracking().Where(e => e.FromId == serverNode && e.Type == GraphTypes.Edges.Runs)
                .Join(db.GraphNodes, e => e.ToId, n => n.Id, (e, n) => n.Properties).ToListAsync(ct);
            var pbx = services.Select(p => p.GetValueOrDefault("name")).FirstOrDefault(n => n is not null && VoiceServices.Contains(n));
            var publicIp = await db.GraphEdges.AsNoTracking().Where(e => e.FromId == serverNode && e.Type == GraphTypes.Edges.ExposedOn)
                .Join(db.GraphNodes, e => e.ToId, n => n.Id, (e, n) => n.Key).FirstOrDefaultAsync(ct);
            var sipAttacks = attacks.Where(e => (e.FromId == trunk.Id || e.FromId == serverNode) &&
                e.Properties.GetValueOrDefault("guard") == "voice").ToList();
            var asset = await db.Assets.AsNoTracking().Where(a => a.OrganizationId == org && a.Kind == AssetKind.SipTrunk)
                .ToListAsync(ct);
            var assetId = asset.FirstOrDefault(a => GraphInventory.Normalize(a.Identifier) == trunk.Key)?.Id;
            var restricted = assetId is Guid id && organization.Settings.ContainsKey($"voice.trunk:{id:N}:allowed-prefixes");
            if (pbx is null || publicIp is null || sipAttacks.Count == 0 || restricted) continue;
            if (!Fresh($"{GraphRule.SipExposedUnderAttack}:{trunk.Id}", sipAttacks.Count.ToString())) continue;
            var server = Guid.Parse((await db.GraphNodes.AsNoTracking().SingleAsync(n => n.Id == serverNode, ct)).Key);
            findings.Add(new(Event(server, trunk.TenantId, null), new RuleMatch(GraphRule.SipExposedUnderAttack, Severity.Warning,
                $"Exposed PBX trunk {trunk.Key} under SIP attack",
                $"Trunk {trunk.Key} has no dialing allowlist, {pbx} runs on {publicIp} and {sipAttacks.Count} sources sent SIP " +
                $"authentication failures in 24 hours ({sipAttacks.Sum(e => e.Count)} attempts).",
                new Dictionary<string, string>
                {
                    ["trunk"] = trunk.Key, ["pbx"] = pbx, ["publicIp"] = publicIp, ["dialing"] = "unrestricted",
                    ["attackers"] = sipAttacks.Count.ToString(), ["attempts"] = sipAttacks.Sum(e => e.Count).ToString(),
                    ["subgraph"] = string.Join(",", sipAttacks.Select(e => e.Id).Prepend(serverNode).Prepend(trunk.Id)),
                }, [], IncidentKey: $"{GraphRule.SipExposedUnderAttack}:{trunk.Key}")));
        }

        // G2.6: a mailbox under attack whose sending IP is shared by three or more customers.
        foreach (var group in attacks.GroupBy(e => e.FromId))
        {
            var mailbox = await db.GraphNodes.AsNoTracking().SingleAsync(n => n.Id == group.Key, ct);
            var attempts = group.Sum(e => e.Count);
            if (mailbox.Type != GraphTypes.Nodes.Mailbox || attempts < 20 || !Enabled(GraphRule.SharedIpMailboxAttack, mailbox.TenantId)) continue;
            var ips = await db.GraphEdges.AsNoTracking().Where(e => e.FromId == mailbox.Id && e.Type == GraphTypes.Edges.SendsViaIp)
                .Select(e => e.ToId).ToListAsync(ct);
            foreach (var ipId in ips)
            {
                var customers = await db.GraphEdges.AsNoTracking().Where(e => e.ToId == ipId && e.Type == GraphTypes.Edges.SendsViaIp &&
                    e.TenantId != null).Select(e => e.TenantId).Distinct().CountAsync(ct);
                if (customers < 3) continue;
                var ip = (await db.GraphNodes.AsNoTracking().SingleAsync(n => n.Id == ipId, ct)).Key;
                if (!Fresh($"{GraphRule.SharedIpMailboxAttack}:{mailbox.Id}:{ipId}", customers.ToString())) continue;
                if (await ServerOf(mailbox.Id) is not Guid server) continue;
                findings.Add(new(Event(server, mailbox.TenantId, null), new RuleMatch(GraphRule.SharedIpMailboxAttack, Severity.Warning,
                    $"Attacked mailbox {mailbox.Key} shares sending IP {ip}",
                    $"{mailbox.Key} saw {attempts} failed logins in 24 hours. If it is taken over, spam from {ip} affects " +
                    $"{customers} customers that send through it.",
                    new Dictionary<string, string>
                    {
                        ["mailbox"] = mailbox.Key, ["sendingIp"] = ip, ["customers"] = customers.ToString(),
                        ["attempts"] = attempts.ToString(),
                        ["subgraph"] = string.Join(",", group.Select(e => e.Id).Prepend(ipId).Prepend(mailbox.Id)),
                    }, [], IncidentKey: $"{GraphRule.SharedIpMailboxAttack}:{mailbox.Key}")));
            }
        }

        var json = JsonSerializer.Serialize(emitted, Json);
        if (emittedRow is null) db.GraphRollups.Add(new GraphRollup { OrganizationId = org, Kind = Emitted, Json = json, ComputedAt = now });
        else { emittedRow.Json = json; emittedRow.ComputedAt = now; }
        return findings;
    }
}
