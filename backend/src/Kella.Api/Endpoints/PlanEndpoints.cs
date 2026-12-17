using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

/// <summary>Lite plan usage for the dashboard card (steps L2/L3).</summary>
public static class PlanEndpoints
{
    public static IResult PlanLimitError(PlanLimitCheck check) => Results.Json(new
    {
        error = "plan_limit",
        resource = check.Resource,
        limit = check.Limit,
        current = check.Current,
        message = check.Message,
    }, statusCode: StatusCodes.Status409Conflict);

    public static void MapPlanEndpoints(this WebApplication app, bool requireAuth)
    {
        var g = app.MapGroup("/api").AddEndpointFilter<RequireOrgFilter>();
        if (requireAuth) g.RequireAuthorization();
        g.MapGet("/plan", async (KellaDbContext db, OrgContext org, PlanLimitService plans,
            EditionState edition, CancellationToken ct) =>
        {
            var organizationId = org.OrganizationId!.Value;
            var plan = await plans.GetAsync(organizationId, ct);
            return Results.Ok(new
            {
                edition = edition.IsLite ? "lite" : "full",
                tier = plan?.Tier,
                source = plan?.Source,
                limits = plan is null ? null : new
                {
                    servers = plan.Servers,
                    monitors = plan.Monitors,
                    monitorIntervalSec = plan.MonitorIntervalSec,
                    retentionDays = plan.RetentionDays,
                    members = plan.Members,
                    webGuard = plan.WebGuard,
                    whiteLabel = plan.WhiteLabel,
                },
                usage = new
                {
                    servers = await db.Servers.CountAsync(s => s.Status != ServerStatus.Disabled, ct),
                    members = await db.Users.CountAsync(ct),
                    monitors = 0, // uptime monitors arrive in step L4
                },
            });
        });
    }
}
