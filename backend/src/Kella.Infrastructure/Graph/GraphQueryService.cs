using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Graph;

/// <summary>
/// Bounded graph traversal shared by every graph feature (G1.8). A breadth-first walk issues one
/// query per depth level for the edges touching the frontier, keeps a visited set (cycle safe),
/// stops at <see cref="MaxDepth"/>, at <see cref="MaxRows"/> visited nodes and edges, and at a per-query
/// timeout. Every query is filtered by organization; restricted viewers walk only edges owned by
/// their customer or workspace.
/// </summary>
public sealed class GraphQueryService(KellaDbContext db, int maxRows = GraphQueryService.MaxRows)
{
    public const int MaxDepth = 6;
    public const int MaxRows = 50_000;
    public static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(5);

    public sealed record Scope(Guid OrganizationId, Guid? TenantId = null, Guid? WorkspaceId = null)
    {
        public bool Restricted => TenantId.HasValue || WorkspaceId.HasValue;
    }

    public sealed record Traversal(IReadOnlyList<GraphNode> Nodes, IReadOnlyList<GraphEdge> Edges,
        IReadOnlyDictionary<Guid, int> Depth, bool Truncated, IReadOnlyDictionary<Guid, GraphEdge> Parent)
    {
        /// <summary>Edges from the start node to <paramref name="nodeId"/> along the walk (evidence path).</summary>
        public IReadOnlyList<GraphEdge> PathTo(Guid nodeId)
        {
            var path = new List<GraphEdge>();
            var current = nodeId;
            while (Parent.TryGetValue(current, out var edge))
            {
                path.Add(edge);
                current = edge.FromId == current ? edge.ToId : edge.FromId;
            }
            path.Reverse();
            return path;
        }
    }

    public IQueryable<GraphNode> VisibleNodes(Scope scope)
    {
        var nodes = db.GraphNodes.AsNoTracking().Where(n => n.OrganizationId == scope.OrganizationId && n.RemovedAt == null);
        if (scope.TenantId is Guid tenant) nodes = nodes.Where(n => n.TenantId == tenant);
        if (scope.WorkspaceId is Guid workspace) nodes = nodes.Where(n => n.WorkspaceId == workspace);
        return nodes;
    }

    private IQueryable<GraphEdge> VisibleEdges(Scope scope)
    {
        var edges = db.GraphEdges.AsNoTracking().Where(e => e.OrganizationId == scope.OrganizationId);
        if (scope.TenantId is Guid tenant) edges = edges.Where(e => e.TenantId == tenant);
        if (scope.WorkspaceId is Guid workspace) edges = edges.Where(e => e.WorkspaceId == workspace);
        return edges;
    }

    /// <summary>
    /// Walks outward from <paramref name="startId"/> in both edge directions. Returns null when the
    /// start node is not visible to the scope. Restricted scopes start only from their own nodes.
    /// </summary>
    public async Task<Traversal?> TraverseAsync(Scope scope, Guid startId, int depth, CancellationToken ct,
        IReadOnlyCollection<string>? edgeTypes = null)
    {
        depth = Math.Clamp(depth, 0, MaxDepth);
        var start = await WithTimeout(token => VisibleNodes(scope).SingleOrDefaultAsync(n => n.Id == startId, token), ct);
        if (start is null) return null;
        var nodes = new Dictionary<Guid, GraphNode> { [start.Id] = start };
        var depths = new Dictionary<Guid, int> { [start.Id] = 0 };
        var edges = new Dictionary<Guid, GraphEdge>();
        var parents = new Dictionary<Guid, GraphEdge>();
        var pendingParent = new Dictionary<Guid, GraphEdge>();
        var frontier = new List<Guid> { start.Id };
        var truncated = false;
        var edgeQuery = VisibleEdges(scope);
        if (edgeTypes is { Count: > 0 }) edgeQuery = edgeQuery.Where(e => edgeTypes.Contains(e.Type));

        for (var level = 1; level <= depth && frontier.Count > 0 && !truncated; level++)
        {
            var current = frontier;
            var budget = maxRows - nodes.Count - edges.Count;
            var found = await WithTimeout(token => edgeQuery
                .Where(e => current.Contains(e.FromId) || current.Contains(e.ToId))
                .OrderBy(e => e.Id).Take(budget + 1).ToListAsync(token), ct);
            if (found.Count > budget) { truncated = true; found = found.Take(budget).ToList(); }
            var nextIds = new HashSet<Guid>();
            foreach (var edge in found)
            {
                if (!edges.TryAdd(edge.Id, edge)) continue;
                foreach (var id in new[] { edge.FromId, edge.ToId })
                    if (!depths.ContainsKey(id) && nextIds.Add(id)) pendingParent[id] = edge;
            }
            if (nextIds.Count == 0) break;
            var ids = nextIds.ToList();
            var reached = await WithTimeout(token => db.GraphNodes.AsNoTracking()
                .Where(n => n.OrganizationId == scope.OrganizationId && n.RemovedAt == null && ids.Contains(n.Id))
                .ToListAsync(token), ct);
            frontier = [];
            foreach (var node in reached)
            {
                if (nodes.Count + edges.Count >= maxRows) { truncated = true; break; }
                nodes[node.Id] = node;
                depths[node.Id] = level;
                parents[node.Id] = pendingParent[node.Id];
                frontier.Add(node.Id);
            }
        }
        // Edges whose far end was not loaded (removed node or row cap) are not returned.
        var kept = edges.Values.Where(e => nodes.ContainsKey(e.FromId) && nodes.ContainsKey(e.ToId)).ToList();
        return new Traversal(nodes.Values.ToList(), kept, depths, truncated, parents);
    }

    private static async Task<T> WithTimeout<T>(Func<CancellationToken, Task<T>> query, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(QueryTimeout);
        try { return await query(timeout.Token); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException($"Graph query exceeded {QueryTimeout.TotalSeconds:0} seconds.");
        }
    }
}
