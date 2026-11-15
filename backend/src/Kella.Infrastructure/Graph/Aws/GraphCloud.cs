using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Kella.Core.Domain;
using Kella.Core.Graph;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Graph.Aws;

/// <summary>
/// AWS connector settings, collection and projection into the organization's graph (G4.4, G4.5, G4.7).
/// A failed collection keeps the last projected cloud nodes and reports them as stale.
/// </summary>
public static partial class GraphCloud
{
    public const string RoleSetting = "graph.aws.role_arn";
    public const string ExternalIdSetting = "graph.aws.external_id";
    public const string RegionsSetting = "graph.aws.regions";
    public const string StatusKind = "aws-status";
    public const string SnapshotKind = "aws-snapshot";
    public static readonly TimeSpan Interval = TimeSpan.FromHours(1);
    public static readonly int[] SensitivePorts = [22, 3389, 3306, 5432, 6379, 9200, 27017, 2375, 11211, 5060];

    [GeneratedRegex(@"^arn:aws(-[a-z]+)*:iam::\d{12}:role/[\w+=,.@/-]{1,512}$")] public static partial Regex RoleArn();
    [GeneratedRegex(@"^[a-z]{2}(-gov)?-[a-z]+-\d$")] public static partial Regex Region();

    public static AwsConnection? Connection(IReadOnlyDictionary<string, string> settings) =>
        settings.GetValueOrDefault(RoleSetting) is { } role && settings.GetValueOrDefault(ExternalIdSetting) is { } external &&
        settings.GetValueOrDefault(RegionsSetting) is { Length: > 0 } regions
            ? new AwsConnection(role, external, regions.Split(',')) : null;

    public static string NewExternalId() => "kella-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

    /// <summary>Collects when due (or forced), audits every API call and projects the result.</summary>
    public static async Task<AwsStatus?> CollectAsync(KellaDbContext db, IAwsInventorySource source, Organization organization,
        DateTimeOffset now, bool force, CancellationToken ct)
    {
        if (Connection(organization.Settings) is not { } connection) return null;
        var (previous, _) = await GraphRollups.ReadAsync<AwsStatus>(db, organization.Id, StatusKind, ct);
        if (!force && previous?.LastAttemptAt is { } last && now - last < Interval) return previous;
        var calls = new List<AwsCall>();
        AwsStatus status;
        try
        {
            var inventory = await source.CollectAsync(connection, calls.Add, ct);
            await ProjectAsync(db, organization.Id, inventory, now, ct);
            await StoreAsync(db, organization.Id, SnapshotKind, JsonSerializer.Serialize(inventory, GraphRollups.Json), now, ct);
            status = new AwsStatus(now, now, "ok", null, inventory.Instances.Count, inventory.SecurityGroups.Count,
                inventory.LoadBalancers.Count, inventory.Roles.Count);
        }
        catch (AwsCollectionException ex)
        {
            status = (previous ?? new AwsStatus(null, null, "error", null, 0, 0, 0, 0)) with { LastAttemptAt = now, State = ex.State, Error = ex.Message };
        }
        foreach (var call in calls)
            db.AuditLog.Add(new AuditEntry
            {
                OrganizationId = organization.Id, ActorType = "system", ActorId = "graph-aws",
                Verb = call.Ok ? "graph.aws.call" : "graph.aws.call_failed",
                Target = $"aws:{call.Service}:{call.Operation}:{call.Region}", DataJson = JsonSerializer.Serialize(call, GraphRollups.Json),
                Ts = now,
            });
        await StoreAsync(db, organization.Id, StatusKind, JsonSerializer.Serialize(status, GraphRollups.Json), now, ct);
        return status;
    }

    private static async Task StoreAsync(KellaDbContext db, Guid organizationId, string kind, string json, DateTimeOffset now, CancellationToken ct)
    {
        var row = await db.GraphRollups.SingleOrDefaultAsync(r => r.OrganizationId == organizationId && r.Kind == kind, ct);
        if (row is null) db.GraphRollups.Add(row = new GraphRollup { OrganizationId = organizationId, Kind = kind, Json = json });
        row.Json = json;
        row.ComputedAt = now;
    }

    /// <summary>Projects one successful snapshot; cloud nodes absent from it are marked removed.</summary>
    public static async Task ProjectAsync(KellaDbContext db, Guid organizationId, AwsInventory inventory, DateTimeOffset now, CancellationToken ct)
    {
        var writer = new GraphWriter(db, organizationId, new GraphOptions(), now);
        var seen = new HashSet<Guid>();
        var edges = new HashSet<Guid>();
        async Task<GraphNode?> Node(string type, string key, Dictionary<string, string> properties)
        {
            var node = await writer.NodeAsync(type, key, GraphWriter.Cloud, properties, null, null, ct);
            if (node is not null) seen.Add(node.Id);
            return node;
        }
        async Task Edge(string type, GraphNode? from, GraphNode? to)
        {
            if (from is null || to is null) return;
            var edge = await writer.EdgeAsync(type, from, to, GraphWriter.Cloud, aggregate: false, ct);
            if (edge is not null) edges.Add(edge.Id);
        }

        var groups = new Dictionary<string, GraphNode?>();
        foreach (var group in inventory.SecurityGroups)
        {
            var open = OpenToWorld(group).ToList();
            groups[group.GroupId] = await Node(GraphTypes.Nodes.SecurityGroup, group.GroupId, new()
            {
                ["provider"] = "aws", ["region"] = group.Region, ["name"] = group.Name,
                ["openToWorld"] = string.Join(",", open.Select(o => o.Label)),
                ["sensitiveOpen"] = string.Join(",", open.Where(o => o.Sensitive).Select(o => o.Label)),
            });
        }
        var roles = new Dictionary<string, GraphNode?>();
        foreach (var role in inventory.Roles)
        {
            var node = await Node(GraphTypes.Nodes.IamRole, role.Arn, new()
            {
                ["provider"] = "aws", ["name"] = role.Name, ["policies"] = string.Join(",", role.Policies), ["broad"] = role.Broad ? "true" : "false",
            });
            foreach (var profile in role.InstanceProfileArns) roles[profile] = node;
        }
        var servers = await db.Servers.AsNoTracking().Where(s => s.OrganizationId == organizationId && s.Status != ServerStatus.Disabled).ToListAsync(ct);
        var instances = new Dictionary<string, GraphNode?>();
        foreach (var instance in inventory.Instances)
        {
            var node = await Node(GraphTypes.Nodes.CloudInstance, instance.InstanceId, new()
            {
                ["provider"] = "aws", ["region"] = instance.Region, ["state"] = instance.State, ["name"] = instance.Name ?? instance.InstanceId,
                ["privateIp"] = instance.PrivateIp ?? "",
            });
            instances[instance.InstanceId] = node;
            var publicIps = inventory.ElasticIps.Where(e => e.InstanceId == instance.InstanceId).Select(e => e.PublicIp)
                .Append(instance.PublicIp).OfType<string>().Distinct();
            foreach (var ip in publicIps)
                await Edge(GraphTypes.Edges.ExposedOn, node, await Node(GraphTypes.Nodes.IpAddress, Normalize(ip), new()));
            foreach (var group in instance.SecurityGroupIds) await Edge(GraphTypes.Edges.AllowsIngress, groups.GetValueOrDefault(group), node);
            if (instance.InstanceProfileArn is { } profile) await Edge(GraphTypes.Edges.Assumes, node, roles.GetValueOrDefault(profile));
            // Link the agent-reported server by its public or private address.
            foreach (var server in servers.Where(s => s.PublicIp is not null &&
                         (s.PublicIp == instance.PublicIp || s.PublicIp == instance.PrivateIp || publicIps.Contains(s.PublicIp))))
                await Edge(GraphTypes.Edges.HostedOn, await writer.FindNodeAsync(GraphTypes.Nodes.Server, server.Id.ToString("D"), ct), node);
        }
        foreach (var balancer in inventory.LoadBalancers)
        {
            var node = await Node(GraphTypes.Nodes.LoadBalancer, balancer.Arn, new()
            {
                ["provider"] = "aws", ["region"] = balancer.Region, ["name"] = balancer.Name, ["scheme"] = balancer.Scheme,
                ["dnsName"] = balancer.DnsName ?? "",
            });
            foreach (var target in balancer.TargetInstanceIds) await Edge(GraphTypes.Edges.RoutesTo, node, instances.GetValueOrDefault(target));
            foreach (var group in balancer.SecurityGroupIds) await Edge(GraphTypes.Edges.AllowsIngress, groups.GetValueOrDefault(group), node);
        }

        var cloudNodes = await db.GraphNodes.IgnoreQueryFilters().Where(n => n.OrganizationId == organizationId && n.Origin == GraphWriter.Cloud &&
            n.RemovedAt == null).ToListAsync(ct);
        foreach (var gone in cloudNodes.Where(n => !seen.Contains(n.Id))) gone.RemovedAt = now;
        var cloudEdges = await db.GraphEdges.IgnoreQueryFilters().Where(e => e.OrganizationId == organizationId && e.Origin == GraphWriter.Cloud)
            .ToListAsync(ct);
        db.GraphEdges.RemoveRange(cloudEdges.Where(e => !edges.Contains(e.Id)));
    }

    public sealed record OpenRule(string Label, int? Port, bool Sensitive);

    /// <summary>Ingress rules open to 0.0.0.0/0 or ::/0, flagged when they include a sensitive port.</summary>
    public static IEnumerable<OpenRule> OpenToWorld(AwsSecurityGroup group)
    {
        foreach (var rule in group.Ingress.Where(r => r.Sources.Any(s => s is "0.0.0.0/0" or "::/0")))
        {
            var all = rule.Protocol == "-1" || rule.FromPort is null or -1;
            var from = all ? 0 : rule.FromPort!.Value;
            var to = all ? 65535 : rule.ToPort ?? from;
            var label = all ? "all traffic" : from == to ? $"{from}/{rule.Protocol}" : $"{from}-{to}/{rule.Protocol}";
            var sensitive = SensitivePorts.Where(p => p >= from && p <= to).ToList();
            yield return new OpenRule(label, all ? null : from, sensitive.Count > 0);
        }
    }

    private static string Normalize(string ip) =>
        IPAddress.TryParse(ip, out var address) ? (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString() : ip;
}
