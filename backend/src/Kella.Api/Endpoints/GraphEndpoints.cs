using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Graph;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public sealed record GraphSettingsInput(bool Enabled);
public sealed record GraphAwsInput(string RoleArn, string[] Regions);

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
                sources = new
                {
                    agent = state?.ReconciledAt,
                    aws = (await GraphRollups.ReadAsync<Kella.Infrastructure.Graph.Aws.AwsStatus>(db, organization.Id,
                        Kella.Infrastructure.Graph.Aws.GraphCloud.StatusKind, ct)).Value,
                },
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
            HttpContext http, GraphQueryService graph, GraphBudget budget, CancellationToken ct) =>
        {
            if (await DisabledAsync(db, org, ct)) return Disabled();
            using var lease = budget.TryEnter(org.OrganizationId!.Value);
            if (lease is null) return Busy();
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

        g.MapGet("/nodes/{id:guid}/blast-radius", async (Guid id, int? depth, KellaDbContext db, OrgContext org,
            HttpContext http, GraphBudget budget, CancellationToken ct) =>
        {
            if (await DisabledAsync(db, org, ct)) return Disabled();
            using var lease = budget.TryEnter(org.OrganizationId!.Value);
            if (lease is null) return Busy();
            try
            {
                var result = await new GraphAnalysis(db).BlastRadiusAsync(Scope(org, http), id, depth ?? 4, ct);
                return result is null ? Results.NotFound() : Results.Ok(result);
            }
            catch (TimeoutException ex) { return Results.Problem(ex.Message, statusCode: 503); }
        }).WithMetadata(new ScopedDashboardRead());

        g.MapGet("/exposure", async (int? offset, int? limit, KellaDbContext db, OrgContext org, HttpContext http, CancellationToken ct) =>
        {
            if (await DisabledAsync(db, org, ct)) return Disabled();
            var (rows, meta) = await GraphRollups.ReadAsync<List<GraphAnalysis.ExposureRow>>(db, org.OrganizationId!.Value, GraphRollups.Exposure, ct);
            var scope = Scope(org, http);
            var visible = (rows ?? []).AsEnumerable();
            if (scope.Restricted)
            {
                var own = await OwnTenantsAsync(db, scope, ct);
                visible = visible.Where(r => r.TenantIds.Any(own.Contains))
                    .Select(r => r with { Tenants = [], TenantIds = r.TenantIds.Where(own.Contains).ToList() });
            }
            return Page(visible, meta, offset, limit);
        }).WithMetadata(new ScopedDashboardRead());

        g.MapGet("/shared", async (int? offset, int? limit, KellaDbContext db, OrgContext org, HttpContext http, CancellationToken ct) =>
        {
            if (await DisabledAsync(db, org, ct)) return Disabled();
            if (Scope(org, http).Restricted) return Results.Forbid();
            var (rows, meta) = await GraphRollups.ReadAsync<List<GraphAnalysis.SharedResource>>(db, org.OrganizationId!.Value, GraphRollups.Shared, ct);
            return Page(rows ?? [], meta, offset, limit);
        });

        g.MapGet("/campaigns", async (int? offset, int? limit, KellaDbContext db, OrgContext org, HttpContext http, CancellationToken ct) =>
        {
            if (await DisabledAsync(db, org, ct)) return Disabled();
            if (Scope(org, http).Restricted) return Results.Forbid();
            var (rows, meta) = await GraphRollups.ReadAsync<List<GraphAnalysis.Campaign>>(db, org.OrganizationId!.Value, GraphRollups.Campaigns, ct);
            return Page(rows ?? [], meta, offset, limit);
        });

        g.MapGet("/risk", async (string? type, int? offset, int? limit, KellaDbContext db, OrgContext org, HttpContext http, CancellationToken ct) =>
        {
            if (await DisabledAsync(db, org, ct)) return Disabled();
            var (rows, meta) = await GraphRollups.ReadAsync<List<GraphAnalysis.RiskScore>>(db, org.OrganizationId!.Value, GraphRollups.Risk, ct);
            var visible = (rows ?? []).Where(r => type is null || r.Type == type);
            var scope = Scope(org, http);
            if (scope.Restricted)
            {
                var own = await OwnTenantsAsync(db, scope, ct);
                visible = visible.Where(r => r.Type == Kella.Core.Graph.GraphTypes.Nodes.Tenant && r.TenantId is Guid t && own.Contains(t))
                    .Select(r => r with { Contributions = r.Contributions.Select(c => c with { Edges = [] }).ToList() });
            }
            return Page(visible, meta, offset, limit);
        }).WithMetadata(new ScopedDashboardRead());

        // G3.7: deterministic report inputs, separate from any AI narrative.
        g.MapGet("/report", async (KellaDbContext db, OrgContext org, HttpContext http, CancellationToken ct) =>
        {
            if (await DisabledAsync(db, org, ct)) return Disabled();
            if (Scope(org, http).Restricted) return Results.Forbid();
            var id = org.OrganizationId!.Value;
            var (risk, riskMeta) = await GraphRollups.ReadAsync<List<GraphAnalysis.RiskScore>>(db, id, GraphRollups.Risk, ct);
            var (exposure, exposureMeta) = await GraphRollups.ReadAsync<List<GraphAnalysis.ExposureRow>>(db, id, GraphRollups.Exposure, ct);
            var (shared, sharedMeta) = await GraphRollups.ReadAsync<List<GraphAnalysis.SharedResource>>(db, id, GraphRollups.Shared, ct);
            var (campaigns, campaignMeta) = await GraphRollups.ReadAsync<List<GraphAnalysis.Campaign>>(db, id, GraphRollups.Campaigns, ct);
            return Results.Ok(new
            {
                kind = "deterministic",
                computedAt = new[] { riskMeta, exposureMeta, sharedMeta, campaignMeta }.Where(m => m is not null).Select(m => m!.ComputedAt)
                    .DefaultIfEmpty().Min(),
                topRisk = (risk ?? []).Take(10).Select(r => new { r.Type, r.Name, r.Score }),
                exposedServices = (exposure ?? []).Select(r => new
                {
                    r.Server, r.PublicIps, services = r.Services.Where(s => s.Exposure != "unknown").Select(s => s.Name), unknown = r.Services.Count(s => s.Exposure == "unknown"),
                }),
                sharedResources = (shared ?? []).Where(r => r.Tenants > 1).Take(10).Select(r => new { r.Type, r.Name, r.Tenants, r.Reputation }),
                campaigns = (campaigns ?? []).Select(c => new { c.Ip, c.Tenants, c.Guards, c.Servers, c.Attempts }),
            });
        });

        // G4.2/G4.3: prioritized vulnerabilities with remediation state.
        g.MapGet("/vulnerabilities", async (bool? includeFixed, int? offset, int? limit, KellaDbContext db, OrgContext org, HttpContext http,
            CancellationToken ct) =>
        {
            if (await DisabledAsync(db, org, ct)) return Disabled();
            if (Scope(org, http).Restricted) return Results.Forbid();
            var (rows, meta) = await GraphRollups.ReadAsync<List<GraphVulnerabilities.Priority>>(db, org.OrganizationId!.Value,
                GraphRollups.Vulnerabilities, ct);
            var visible = (rows ?? []).Where(r => includeFixed == true || r.State != GraphVulnerabilities.FixedVerified);
            return Page(visible, meta, offset, limit);
        });

        app.MapPost("/api/graph/vulnerabilities/{edgeId:guid}/acknowledge", async (Guid edgeId, KellaDbContext db, OrgContext org,
            HttpContext http, CancellationToken ct) =>
        {
            if (await DisabledAsync(db, org, ct)) return Disabled();
            var edge = await db.GraphEdges.SingleOrDefaultAsync(e => e.Id == edgeId && e.Type == Kella.Core.Graph.GraphTypes.Edges.HasVuln, ct);
            if (edge is null) return Results.NotFound();
            if (edge.Properties.GetValueOrDefault("state") != GraphVulnerabilities.Open) return Results.Conflict();
            edge.Properties = new(edge.Properties)
            {
                ["state"] = GraphVulnerabilities.Acknowledged,
                ["acknowledgedBy"] = http.User.FindFirst("sub")?.Value ?? "system",
                ["acknowledgedAt"] = DateTimeOffset.UtcNow.ToString("O"),
            };
            TenantEndpoints.Audit(db, edge.OrganizationId, http, "graph.vulnerability.acknowledged", $"graph-edge:{edge.Id}");
            await db.SaveChangesAsync(ct);
            return Results.NoContent();
        }).RequireAuthorization().AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<ResponderFilter>();

        // G4.4: read-only AWS connector settings. Kella's deployment credentials assume this role with the external ID.
        app.MapGet("/api/settings/graph/aws", async (KellaDbContext db, OrgContext org, CancellationToken ct) =>
        {
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == org.OrganizationId, ct);
            var (status, _) = await GraphRollups.ReadAsync<Kella.Infrastructure.Graph.Aws.AwsStatus>(db, organization.Id,
                Kella.Infrastructure.Graph.Aws.GraphCloud.StatusKind, ct);
            return Results.Ok(new
            {
                roleArn = organization.Settings.GetValueOrDefault(Kella.Infrastructure.Graph.Aws.GraphCloud.RoleSetting),
                regions = organization.Settings.GetValueOrDefault(Kella.Infrastructure.Graph.Aws.GraphCloud.RegionsSetting)?.Split(',') ?? [],
                externalId = organization.Settings.GetValueOrDefault(Kella.Infrastructure.Graph.Aws.GraphCloud.ExternalIdSetting),
                status,
                permissions = Kella.Infrastructure.Graph.Aws.AwsSdkInventorySource.Operations.Where(o => o != "sts:AssumeRole"),
            });
        }).RequireAuthorization().AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();

        app.MapPut("/api/settings/graph/aws", async (GraphAwsInput input, KellaDbContext db, OrgContext org, HttpContext http,
            CancellationToken ct) =>
        {
            var regions = input.Regions.Select(r => r.Trim()).Where(r => r.Length > 0).Distinct().ToArray();
            if (!Kella.Infrastructure.Graph.Aws.GraphCloud.RoleArn().IsMatch(input.RoleArn) || regions.Length is 0 or > 20 ||
                !regions.All(r => Kella.Infrastructure.Graph.Aws.GraphCloud.Region().IsMatch(r)))
                return Results.Problem("Enter an IAM role ARN and one to twenty AWS region names.", statusCode: 400);
            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            var settings = new Dictionary<string, string>(organization.Settings)
            {
                [Kella.Infrastructure.Graph.Aws.GraphCloud.RoleSetting] = input.RoleArn,
                [Kella.Infrastructure.Graph.Aws.GraphCloud.RegionsSetting] = string.Join(',', regions),
            };
            settings.TryAdd(Kella.Infrastructure.Graph.Aws.GraphCloud.ExternalIdSetting, Kella.Infrastructure.Graph.Aws.GraphCloud.NewExternalId());
            organization.Settings = settings;
            TenantEndpoints.Audit(db, organization.Id, http, "graph.aws.configured", $"organization:{organization.Id}");
            await db.SaveChangesAsync(ct);
            return Results.Ok(new { externalId = settings[Kella.Infrastructure.Graph.Aws.GraphCloud.ExternalIdSetting] });
        }).RequireAuthorization().AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();

        app.MapDelete("/api/settings/graph/aws", async (KellaDbContext db, OrgContext org, HttpContext http, CancellationToken ct) =>
        {
            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            var settings = new Dictionary<string, string>(organization.Settings);
            foreach (var key in new[] { Kella.Infrastructure.Graph.Aws.GraphCloud.RoleSetting, Kella.Infrastructure.Graph.Aws.GraphCloud.RegionsSetting })
                settings.Remove(key);
            organization.Settings = settings;
            TenantEndpoints.Audit(db, organization.Id, http, "graph.aws.removed", $"organization:{organization.Id}");
            await db.SaveChangesAsync(ct);
            return Results.NoContent();
        }).RequireAuthorization().AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();

        app.MapPost("/api/graph/refresh", async (KellaDbContext db, OrgContext org, HttpContext http,
            GraphMaintenanceService maintenance, GraphBudget budget, CancellationToken ct) =>
        {
            if (await DisabledAsync(db, org, ct)) return Disabled();
            using var lease = budget.TryEnter(org.OrganizationId!.Value);
            if (lease is null) return Busy();
            await maintenance.ReconcileAsync(org.OrganizationId!.Value, "user", http.User.FindFirst("sub")?.Value ?? "system", ct);
            return Results.NoContent();
        }).RequireAuthorization().AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();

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

    private static IResult Busy() => Results.Problem("Graph query budget for this organization is in use; retry shortly.", statusCode: 429);

    private static async Task<HashSet<Guid>> OwnTenantsAsync(KellaDbContext db, GraphQueryService.Scope scope, CancellationToken ct)
    {
        if (scope.TenantId is Guid tenant) return [tenant];
        var workspace = scope.WorkspaceId!.Value;
        return (await db.Assets.AsNoTracking().Where(a => a.WorkspaceId == workspace && a.TenantId != null)
            .Select(a => a.TenantId!.Value).Distinct().ToListAsync(ct)).ToHashSet();
    }

    private static IResult Page<T>(IEnumerable<T> rows, GraphRollup? meta, int? offset, int? limit)
    {
        var list = rows.ToList();
        var skip = Math.Max(0, offset ?? 0);
        var take = Math.Clamp(limit ?? 50, 1, 200);
        return Results.Ok(new { computedAt = meta?.ComputedAt, durationMs = meta?.DurationMs, total = list.Count,
            items = list.Skip(skip).Take(take) });
    }

    private static IResult Disabled() => Results.Problem("The Risk Map is not enabled for this organization.", statusCode: 409);

    private static object NodeDto(GraphNode n) => new
    {
        n.Id, n.Type, n.Key, n.Properties, n.TenantId, n.WorkspaceId, n.FirstSeen, n.LastSeen,
    };
}
