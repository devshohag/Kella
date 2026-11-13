using Kella.Infrastructure;
using Kella.Core;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public sealed record ActionPauseInput(bool? Paused);
public sealed record RulePolicyInput(string? Mode);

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
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            return Results.NoContent();
        });

        group.MapGet("/rules", async (Guid? workspaceId, IEnumerable<IRule> rules, OrgContext org, KellaDbContext db, CancellationToken ct) =>
        {
            if (workspaceId.HasValue && !await db.Workspaces.AnyAsync(w => w.Id == workspaceId, ct))
                return Results.NotFound();
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == org.OrganizationId, ct);
            return Results.Ok(rules.OrderBy(r => r.Code).Select(r => new
            {
                r.Code,
                Mode = organization.Settings.GetValueOrDefault(RulePolicy.Key(r.Code, workspaceId)),
                EffectiveMode = RulePolicy.Resolve(organization.Settings, r.Code, workspaceId, null),
            }));
        });

        group.MapPut("/rules/{code}", async (string code, Guid? workspaceId, RulePolicyInput input, IEnumerable<IRule> rules,
            OrgContext org, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            if (!rules.Any(r => r.Code == code) ||
                (workspaceId.HasValue && !await db.Workspaces.AnyAsync(w => w.Id == workspaceId, ct)))
                return Results.NotFound();
            if (input.Mode is not ("inherit" or RulePolicy.AlertOnly or RulePolicy.Enforce or RulePolicy.Disabled))
                return Results.BadRequest();

            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            var key = RulePolicy.Key(code, workspaceId);
            var mode = input.Mode == "inherit" ? null : input.Mode;
            if (organization.Settings.GetValueOrDefault(key) == mode) return Results.NoContent();
            if (mode is null) organization.Settings.Remove(key);
            else organization.Settings[key] = mode;
            TenantEndpoints.Audit(db, organization.Id, http, "rule.policy_updated", key,
                System.Text.Json.JsonSerializer.Serialize(new { input.Mode, workspaceId }));
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            return Results.NoContent();
        });
    }
}
