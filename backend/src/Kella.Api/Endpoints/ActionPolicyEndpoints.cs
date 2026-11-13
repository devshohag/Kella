using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public sealed record ActionPauseInput(bool? Paused);

public static class ActionPolicyEndpoints
{
    public static void MapActionPolicyEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/settings/actions").RequireAuthorization()
            .AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();

        group.MapGet("", async (OrgContext org, KellaDbContext db, CancellationToken ct) =>
            Results.Ok(new { paused = await ActionPause.IsPausedAsync(db, org.OrganizationId!.Value, ct) }));

        group.MapPut("", async (ActionPauseInput input, OrgContext org, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            if (input.Paused is not bool paused) return Results.BadRequest();
            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            if (ActionPause.IsPaused(organization) == paused) return Results.NoContent();
            organization.Settings[ActionPause.Setting] = paused ? "true" : "false";
            TenantEndpoints.Audit(db, organization.Id, http, paused ? "actions.paused" : "actions.resumed",
                $"organization:{organization.Id}");
            await db.SaveChangesAsync(ct);
            return Results.NoContent();
        });
    }
}
