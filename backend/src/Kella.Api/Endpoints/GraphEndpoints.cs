using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Graph;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public sealed record GraphSettingsInput(bool Enabled);

/// <summary>
/// Risk Map graph foundation endpoints (docs/GRAPH-ROADMAP.md G1.7, G1.8). Reads are organization
/// scoped and restricted viewers only see nodes and relationships of their customer or workspace.
/// </summary>
public static class GraphEndpoints
{
    public static void MapGraphEndpoints(this WebApplication app)
    {
        var g = app.MapGroup("/api/graph").RequireAuthorization().AddEndpointFilter<RequireOrgFilter>();

        g.MapGet("/status", async (KellaDbContext db, OrgContext org, CancellationToken ct) =>
        {
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == org.OrganizationId, ct);
            var state = await db.GraphStates.AsNoTracking().SingleOrDefaultAsync(s => s.OrganizationId == organization.Id, ct);
            return Results.Ok(new
            {
                enabled = GraphOptions.Enabled(organization.Settings),
                nodes = state?.NodeCount ?? 0, edges = state?.EdgeCount ?? 0,
                backfilledAt = state?.BackfilledAt, reconciledAt = state?.ReconciledAt,
                limitReached = state?.LimitReached, limitReachedAt = state?.LimitReachedAt,
            });
        });

        g.MapGet("/nodes", async (string? type, string? search, KellaDbContext db, OrgContext org, HttpContext http,
            GraphQueryService graph, CancellationToken ct) =>
        {
            if (await DisabledAsync(db, org, ct)) return Disabled();
            var query = graph.VisibleNodes(Scope(org, http));
            if (!string.IsNullOrWhiteSpace(type)) query = query.Where(n => n.Type == type);
            if (!string.IsNullOrWhiteSpace(search))
            {
                var term = search.Trim().ToLowerInvariant();
                query = query.Where(n => n.Key.Contains(term));
            }
            var nodes = await query.OrderBy(n => n.Type).ThenBy(n => n.Key).Take(100).ToListAsync(ct);
            return Results.Ok(nodes.Select(NodeDto));
        }).WithMetadata(new ScopedDashboardRead());

        g.MapGet("/nodes/{id:guid}/neighborhood", async (Guid id, int? depth, KellaDbContext db, OrgContext org,
            HttpContext http, GraphQueryService graph, CancellationToken ct) =>
        {
            if (await DisabledAsync(db, org, ct)) return Disabled();
            GraphQueryService.Traversal? walk;
            try { walk = await graph.TraverseAsync(Scope(org, http), id, depth ?? 2, ct); }
            catch (TimeoutException ex) { return Results.Problem(ex.Message, statusCode: 503); }
            if (walk is null) return Results.NotFound();
            return Results.Ok(new
            {
                nodes = walk.Nodes.Select(n => new { node = NodeDto(n), depth = walk.Depth[n.Id] }),
                edges = walk.Edges.Select(e => new
                {
                    e.Id, e.Type, from = e.FromId, to = e.ToId, e.Count, e.FirstSeen, e.LastSeen, e.Properties,
                }),
                truncated = walk.Truncated,
            });
        }).WithMetadata(new ScopedDashboardRead());

        app.MapPut("/api/settings/graph", async (GraphSettingsInput input, KellaDbContext db, OrgContext org,
            HttpContext http, GraphMaintenanceService maintenance, CancellationToken ct) =>
        {
            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            if (GraphOptions.Enabled(organization.Settings) == input.Enabled) return Results.NoContent();
            organization.Settings = new(organization.Settings) { [GraphOptions.EnabledSetting] = input.Enabled ? "true" : "false" };
            TenantEndpoints.Audit(db, organization.Id, http, input.Enabled ? "graph.enabled" : "graph.disabled",
                $"organization:{organization.Id}");
            await db.SaveChangesAsync(ct);
            if (input.Enabled)
                await maintenance.ReconcileAsync(organization.Id, "user", http.User.FindFirst("sub")?.Value ?? "system", ct);
            return Results.NoContent();
        }).RequireAuthorization().AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();
    }

    private static GraphQueryService.Scope Scope(OrgContext org, HttpContext http)
    {
        var access = DashboardScope.From(http);
        return new(org.OrganizationId!.Value, access.TenantId, access.WorkspaceId);
    }

    private static async Task<bool> DisabledAsync(KellaDbContext db, OrgContext org, CancellationToken ct) =>
        !GraphOptions.Enabled(await db.Organizations.AsNoTracking().Where(o => o.Id == org.OrganizationId)
            .Select(o => o.Settings).SingleAsync(ct));

    private static IResult Disabled() => Results.Problem("The Risk Map is not enabled for this organization.", statusCode: 409);

    private static object NodeDto(GraphNode n) => new
    {
        n.Id, n.Type, n.Key, n.Properties, n.TenantId, n.WorkspaceId, n.FirstSeen, n.LastSeen,
    };
}
