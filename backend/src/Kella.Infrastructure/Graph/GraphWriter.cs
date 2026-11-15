using Kella.Core.Domain;
using Kella.Core.Graph;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Graph;

/// <summary>
/// Find-or-create access to one organization's graph inside a caller's DbContext, so graph
/// changes commit in the same SaveChanges as the work that caused them. Enforces the type
/// registry and the per-organization limits; a refused write records why in graph_state.
/// </summary>
public sealed class GraphWriter(KellaDbContext db, Guid organizationId, GraphOptions options, DateTimeOffset now)
{
    public const string Inventory = "inventory";
    public const string Events = "events";
    public const string Cloud = "cloud";
    private GraphState? _state;

    public Guid OrganizationId => organizationId;

    public async Task<GraphState> StateAsync(CancellationToken ct)
    {
        if (_state is not null) return _state;
        _state = db.GraphStates.Local.FirstOrDefault(s => s.OrganizationId == organizationId)
            ?? await db.GraphStates.IgnoreQueryFilters().SingleOrDefaultAsync(s => s.OrganizationId == organizationId, ct);
        if (_state is null)
        {
            _state = new GraphState { OrganizationId = organizationId };
            db.GraphStates.Add(_state);
        }
        return _state;
    }

    public async Task<GraphNode?> FindNodeAsync(string type, string key, CancellationToken ct) =>
        db.GraphNodes.Local.FirstOrDefault(n => n.OrganizationId == organizationId && n.Type == type && n.Key == key)
        ?? await db.GraphNodes.IgnoreQueryFilters()
            .SingleOrDefaultAsync(n => n.OrganizationId == organizationId && n.Type == type && n.Key == key, ct);

    /// <summary>Returns the node, creating it if needed; null when a limit refuses a new node.</summary>
    public async Task<GraphNode?> NodeAsync(string type, string key, string origin, IReadOnlyDictionary<string, string>? properties,
        Guid? tenantId, Guid? workspaceId, CancellationToken ct)
    {
        properties ??= new Dictionary<string, string>();
        GraphTypes.ValidateNode(type, key, properties);
        var node = await FindNodeAsync(type, key, ct);
        if (node is not null)
        {
            node.LastSeen = Max(node.LastSeen, now);
            node.RemovedAt = null;
            if (origin != Events)
            {
                if (node.Origin != Inventory) node.Origin = origin;
                if (origin == Inventory) node.TenantId = tenantId;
                else node.TenantId ??= tenantId;
                if (origin == Inventory) node.WorkspaceId = workspaceId;
                foreach (var (name, value) in properties)
                    if (node.Properties.GetValueOrDefault(name) != value) node.Properties = new(node.Properties) { [name] = value };
            }
            return node;
        }
        var state = await StateAsync(ct);
        if (type == GraphTypes.Nodes.AttackerIp && !await MakeAttackerRoomAsync(state, ct)) return null;
        if (state.NodeCount >= options.MaxNodes)
        {
            Refuse(state, $"Node limit of {options.MaxNodes} reached; new {type} nodes are not recorded.");
            return null;
        }
        node = new GraphNode
        {
            OrganizationId = organizationId, Type = type, Key = key, Origin = origin, TenantId = tenantId,
            WorkspaceId = workspaceId, Properties = new(properties), FirstSeen = now, LastSeen = now,
        };
        db.GraphNodes.Add(node);
        state.NodeCount++;
        return node;
    }

    /// <summary>Returns the edge, creating it if needed. Aggregating writes add one to Count.</summary>
    public async Task<GraphEdge?> EdgeAsync(string type, GraphNode from, GraphNode to, string origin, bool aggregate,
        CancellationToken ct, IReadOnlyDictionary<string, string>? properties = null)
    {
        GraphTypes.ValidateEdge(type, from.Type, to.Type);
        var edge = db.GraphEdges.Local.FirstOrDefault(e => e.OrganizationId == organizationId && e.Type == type &&
                e.FromId == from.Id && e.ToId == to.Id)
            ?? await db.GraphEdges.IgnoreQueryFilters().SingleOrDefaultAsync(e => e.OrganizationId == organizationId &&
                e.Type == type && e.FromId == from.Id && e.ToId == to.Id, ct);
        var tenant = from.TenantId ?? to.TenantId;
        var workspace = from.WorkspaceId ?? to.WorkspaceId;
        if (edge is not null)
        {
            if (aggregate) edge.Count++;
            edge.LastSeen = Max(edge.LastSeen, now);
            edge.TenantId = tenant;
            edge.WorkspaceId = workspace;
            if (origin != Events && edge.Origin != Inventory) edge.Origin = origin;
            if (properties is not null)
                foreach (var (name, value) in properties)
                    if (edge.Properties.GetValueOrDefault(name) != value) edge.Properties = new(edge.Properties) { [name] = value };
            return edge;
        }
        var state = await StateAsync(ct);
        if (state.EdgeCount >= options.MaxEdges)
        {
            Refuse(state, $"Edge limit of {options.MaxEdges} reached; new {type} edges are not recorded.");
            return null;
        }
        edge = new GraphEdge
        {
            OrganizationId = organizationId, Type = type, FromId = from.Id, ToId = to.Id, Origin = origin,
            TenantId = tenant, WorkspaceId = workspace, FirstSeen = now, LastSeen = now,
            Properties = properties is null ? [] : new(properties),
        };
        db.GraphEdges.Add(edge);
        state.EdgeCount++;
        return edge;
    }

    /// <summary>At the attacker cap, evict the least recently seen attacker older than the TTL.</summary>
    private async Task<bool> MakeAttackerRoomAsync(GraphState state, CancellationToken ct)
    {
        var attackers = db.GraphNodes.IgnoreQueryFilters()
            .Where(n => n.OrganizationId == organizationId && n.Type == GraphTypes.Nodes.AttackerIp);
        var tracked = db.ChangeTracker.Entries<GraphNode>()
            .Where(e => e.Entity.OrganizationId == organizationId && e.Entity.Type == GraphTypes.Nodes.AttackerIp).ToList();
        var count = await attackers.CountAsync(ct) + tracked.Count(e => e.State == EntityState.Added) -
            tracked.Count(e => e.State == EntityState.Deleted);
        if (count < options.MaxAttackers) return true;
        var cutoff = now.AddDays(-options.AttackerTtlDays);
        var deleted = tracked.Where(e => e.State == EntityState.Deleted).Select(e => e.Entity.Id).ToList();
        var stale = tracked.Where(e => e.State is EntityState.Added or EntityState.Modified or EntityState.Unchanged &&
                    e.Entity.LastSeen < cutoff).Select(e => e.Entity)
            .Concat(await attackers.Where(n => n.LastSeen < cutoff && !deleted.Contains(n.Id))
                .OrderBy(n => n.LastSeen).Take(1 + deleted.Count).ToListAsync(ct))
            .Where(n => !deleted.Contains(n.Id))
            .OrderBy(n => n.LastSeen).FirstOrDefault();
        if (stale is null)
        {
            Refuse(state, $"Attacker limit of {options.MaxAttackers} reached with none older than {options.AttackerTtlDays} days.");
            return false;
        }
        var edges = (await db.GraphEdges.IgnoreQueryFilters()
                .Where(e => e.OrganizationId == organizationId && (e.FromId == stale.Id || e.ToId == stale.Id)).ToListAsync(ct))
            .Concat(db.GraphEdges.Local.Where(e => e.FromId == stale.Id || e.ToId == stale.Id)).Distinct().ToList();
        db.GraphEdges.RemoveRange(edges);
        db.GraphNodes.Remove(stale);
        state.EdgeCount = Math.Max(0, state.EdgeCount - edges.Count);
        state.NodeCount = Math.Max(0, state.NodeCount - 1);
        return true;
    }

    private void Refuse(GraphState state, string reason)
    {
        state.LimitReached = reason;
        state.LimitReachedAt = now;
    }

    private static DateTimeOffset Max(DateTimeOffset a, DateTimeOffset b) => a > b ? a : b;
}
