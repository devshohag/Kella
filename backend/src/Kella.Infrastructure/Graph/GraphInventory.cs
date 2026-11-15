using System.Net;
using Kella.Core.Domain;
using Kella.Core.Graph;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Graph;

/// <summary>
/// Builds and repairs the inventory part of one organization's graph from Kella's own tables
/// (G1.3 inventory, G1.5 backfill/reconciliation, G1.6 lifecycle): servers, their public, bind and
/// confirmed sending IPs, detected services, mailboxes, domains, sites, SIP trunks, and customer and
/// workspace ownership. Inventory no longer present is marked removed (nodes) or deleted (edges);
/// telemetry edges past their TTL and orphaned telemetry nodes are deleted.
/// </summary>
public sealed class GraphInventory(GraphOptions options)
{
    public sealed record Result(int NodesAdded, int NodesRemoved, int EdgesAdded, int EdgesRemoved, int Expired)
    {
        public bool Changed => NodesAdded + NodesRemoved + EdgesAdded + EdgesRemoved + Expired > 0;
    }

    public static string Normalize(string identifier) => identifier.Trim().TrimEnd('.').ToLowerInvariant();

    public async Task<Result> ReconcileAsync(KellaDbContext db, Guid organizationId, DateTimeOffset now, CancellationToken ct)
    {
        var organization = await db.Organizations.IgnoreQueryFilters().AsNoTracking().SingleAsync(o => o.Id == organizationId, ct);
        var writer = new GraphWriter(db, organizationId, options, now);
        var existingNodes = await db.GraphNodes.IgnoreQueryFilters().Where(n => n.OrganizationId == organizationId).ToListAsync(ct);
        var existingEdges = await db.GraphEdges.IgnoreQueryFilters().Where(e => e.OrganizationId == organizationId).ToListAsync(ct);
        var nodesBefore = existingNodes.Count;
        var edgesBefore = existingEdges.Count;
        var desiredNodes = new HashSet<Guid>();
        var desiredEdges = new HashSet<Guid>();

        async Task<GraphNode?> Node(string type, string key, Dictionary<string, string>? properties = null,
            Guid? tenant = null, Guid? workspace = null)
        {
            var node = await writer.NodeAsync(type, key, GraphWriter.Inventory, properties, tenant, workspace, ct);
            if (node is not null) desiredNodes.Add(node.Id);
            return node;
        }
        async Task Edge(string type, GraphNode? from, GraphNode? to, Dictionary<string, string>? properties = null)
        {
            if (from is null || to is null) return;
            var edge = await writer.EdgeAsync(type, from, to, GraphWriter.Inventory, aggregate: false, ct, properties);
            if (edge is not null) desiredEdges.Add(edge.Id);
        }

        var tenants = new Dictionary<Guid, GraphNode?>();
        foreach (var tenant in await db.Tenants.IgnoreQueryFilters().AsNoTracking()
                     .Where(t => t.OrganizationId == organizationId && t.Status == "active").ToListAsync(ct))
            tenants[tenant.Id] = await Node(GraphTypes.Nodes.Tenant, tenant.Id.ToString("D"),
                new() { ["name"] = tenant.Name }, tenant.Id);
        var workspaces = new Dictionary<Guid, GraphNode?>();
        foreach (var workspace in await db.Workspaces.IgnoreQueryFilters().AsNoTracking()
                     .Where(w => w.OrganizationId == organizationId).ToListAsync(ct))
            workspaces[workspace.Id] = await Node(GraphTypes.Nodes.Workspace, workspace.Id.ToString("D"),
                new() { ["name"] = workspace.Name }, null, workspace.Id);

        var servers = new Dictionary<Guid, GraphNode?>();
        var sendingIps = new Dictionary<Guid, List<GraphNode>>();
        foreach (var server in await db.Servers.IgnoreQueryFilters().AsNoTracking()
                     .Where(s => s.OrganizationId == organizationId && s.Status != ServerStatus.Disabled).ToListAsync(ct))
        {
            var node = await Node(GraphTypes.Nodes.Server, server.Id.ToString("D"), new()
            {
                ["name"] = server.Name, ["hostname"] = server.Hostname, ["os"] = server.Os,
            });
            servers[server.Id] = node;
            if (Ip(server.PublicIp) is { } publicIp)
                await Edge(GraphTypes.Edges.ExposedOn, node, await Node(GraphTypes.Nodes.IpAddress, publicIp));
            var sending = new List<GraphNode>();
            foreach (var (source, value) in new[]
                     {
                         ("confirmed", organization.Settings.GetValueOrDefault(MailSendingAddress.Key(server.Id))),
                         ("postfix_bind", server.Capabilities.GetValueOrDefault("ip.postfix.smtp_bind_v4")),
                         ("postfix_bind", server.Capabilities.GetValueOrDefault("ip.postfix.smtp_bind_v6")),
                     })
            {
                if (Ip(value) is not { } address || await Node(GraphTypes.Nodes.IpAddress, address) is not { } ipNode) continue;
                await Edge(GraphTypes.Edges.SendsViaIp, node, ipNode, new() { ["source"] = source });
                if (!sending.Contains(ipNode)) sending.Add(ipNode);
            }
            sendingIps[server.Id] = sending;
            foreach (var service in server.Detected.Distinct(StringComparer.Ordinal))
                await Edge(GraphTypes.Edges.Runs, node, await Node(GraphTypes.Nodes.Service,
                    $"{server.Id:D}:{service}", new() { ["name"] = service }));
        }

        foreach (var asset in await db.Assets.IgnoreQueryFilters().AsNoTracking()
                     .Where(a => a.OrganizationId == organizationId).ToListAsync(ct))
        {
            var type = asset.Kind switch
            {
                AssetKind.Mailbox => GraphTypes.Nodes.Mailbox,
                AssetKind.Domain => GraphTypes.Nodes.Domain,
                AssetKind.Site => GraphTypes.Nodes.Site,
                AssetKind.SipTrunk => GraphTypes.Nodes.SipTrunk,
                _ => null,
            };
            if (type is null) continue;
            var tenant = asset.TenantId is Guid t && tenants.ContainsKey(t) ? t : (Guid?)null;
            var node = await Node(type, Normalize(asset.Identifier), new() { ["identifier"] = asset.Identifier },
                tenant, asset.WorkspaceId);
            if (tenant is Guid owner) await Edge(GraphTypes.Edges.OwnedBy, node, tenants[owner]);
            if (asset.WorkspaceId is Guid w && workspaces.TryGetValue(w, out var workspace))
                await Edge(GraphTypes.Edges.OwnedBy, node, workspace);
            if (asset.ServerId is Guid s && servers.TryGetValue(s, out var server))
            {
                await Edge(GraphTypes.Edges.HostedOn, node, server);
                if (type == GraphTypes.Nodes.Mailbox)
                    foreach (var ip in sendingIps.GetValueOrDefault(s) ?? [])
                        await Edge(GraphTypes.Edges.SendsViaIp, node, ip);
            }
        }

        // Inventory gone from the tables: keep nodes for incident history, drop their relationships.
        var removedNodes = 0;
        var cloudLinked = existingEdges.Where(e => e.Origin == GraphWriter.Cloud).SelectMany(e => new[] { e.FromId, e.ToId }).ToHashSet();
        foreach (var node in existingNodes.Where(n => n.Origin == GraphWriter.Inventory && n.RemovedAt is null &&
                     !desiredNodes.Contains(n.Id)))
        {
            // Still described by the cloud connector: hand the node over instead of removing it.
            if (cloudLinked.Contains(node.Id)) { node.Origin = GraphWriter.Cloud; continue; }
            node.RemovedAt = now;
            removedNodes++;
        }
        var removed = existingNodes.Where(n => n.RemovedAt is not null).Select(n => n.Id).ToHashSet();
        var attackerCutoff = now.AddDays(-options.AttackerTtlDays);
        var loginCutoff = now.AddDays(-options.LoginTtlDays);
        var removedEdges = 0;
        var expired = 0;
        foreach (var edge in existingEdges)
        {
            var stale = edge.Origin == GraphWriter.Inventory ? !desiredEdges.Contains(edge.Id)
                : removed.Contains(edge.FromId) || removed.Contains(edge.ToId);
            var past = edge.Origin == GraphWriter.Events &&
                (edge.Type == GraphTypes.Edges.AttackedBy && edge.LastSeen < attackerCutoff ||
                 edge.Type == GraphTypes.Edges.LoggedInFrom && edge.LastSeen < loginCutoff);
            if (!stale && !past) continue;
            db.GraphEdges.Remove(edge);
            if (past) expired++; else removedEdges++;
        }
        // Telemetry-only nodes with no remaining relationship are deleted.
        var remainingEdges = db.GraphEdges.Local.Where(e => e.OrganizationId == organizationId).ToList();
        var linked = remainingEdges.SelectMany(e => new[] { e.FromId, e.ToId }).ToHashSet();
        foreach (var node in db.GraphNodes.Local.Where(n => n.OrganizationId == organizationId &&
                     n.Origin == GraphWriter.Events && !linked.Contains(n.Id)).ToList())
        {
            db.GraphNodes.Remove(node);
            expired++;
        }

        var state = await writer.StateAsync(ct);
        state.NodeCount = db.GraphNodes.Local.Count(n => n.OrganizationId == organizationId);
        state.EdgeCount = remainingEdges.Count;
        if (state.NodeCount < options.MaxNodes && state.EdgeCount < options.MaxEdges && state.LimitReached is not null &&
            !state.LimitReached.StartsWith("Attacker", StringComparison.Ordinal))
        {
            state.LimitReached = null;
            state.LimitReachedAt = null;
        }
        state.ReconciledAt = now;
        state.BackfilledAt ??= now;
        var nodesAdded = Math.Max(0, db.GraphNodes.Local.Count(n => n.OrganizationId == organizationId) + expired - nodesBefore);
        var edgesAdded = Math.Max(0, remainingEdges.Count + removedEdges + expired - edgesBefore);
        return new Result(nodesAdded, removedNodes, edgesAdded, removedEdges, expired);
    }

    /// <summary>Deletes every graph row of an organization (disabled organizations).</summary>
    public static async Task<int> DeleteAsync(KellaDbContext db, Guid organizationId, CancellationToken ct)
    {
        var edges = await db.GraphEdges.IgnoreQueryFilters().Where(e => e.OrganizationId == organizationId).ToListAsync(ct);
        var nodes = await db.GraphNodes.IgnoreQueryFilters().Where(n => n.OrganizationId == organizationId).ToListAsync(ct);
        var state = await db.GraphStates.IgnoreQueryFilters().Where(s => s.OrganizationId == organizationId).ToListAsync(ct);
        db.GraphEdges.RemoveRange(edges);
        db.GraphNodes.RemoveRange(nodes);
        db.GraphStates.RemoveRange(state);
        return nodes.Count + edges.Count;
    }

    private static string? Ip(string? value) =>
        IPAddress.TryParse(value, out var address) && !IPAddress.IsLoopback(address)
            ? (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString() : null;
}
