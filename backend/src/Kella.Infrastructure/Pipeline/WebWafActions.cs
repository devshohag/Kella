using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Pipeline;

public sealed class WebWafActions(IServiceScopeFactory scopes, IConfiguration config, CloudflareSiteWaf waf,
    ILogger<WebWafActions> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
        while (await timer.WaitForNextTickAsync(ct))
        {
            List<Guid> organizations;
            try
            {
                using var discovery = scopes.CreateScope();
                organizations = await discovery.ServiceProvider.GetRequiredService<KellaDbContext>()
                    .Organizations.AsNoTracking().Select(o => o.Id).ToListAsync(ct);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                logger.LogError(ex, "Web WAF action organization discovery failed");
                continue;
            }
            foreach (var id in organizations)
            {
                try { await ProcessOrganizationAsync(id, ct); }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    logger.LogError(ex, "Web WAF action processing failed for organization {OrganizationId}", id);
                }
            }
        }
    }

    private async Task ProcessOrganizationAsync(Guid organizationId, CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        await using var transaction = await IpActionGate.LockDeliveryAsync(db, organizationId, ct);
        var now = DateTimeOffset.UtcNow;
        var organization = await db.Organizations.AsNoTracking().SingleOrDefaultAsync(o => o.Id == organizationId, ct);
        if (organization is null) return;
        var actions = await db.Actions.Where(a => (a.Kind == ActionKinds.EnableSiteWaf || a.Kind == ActionKinds.DisableSiteWaf) &&
            (a.Status == ActionStatus.Queued || a.Status == ActionStatus.Sent ||
                (a.Kind == ActionKinds.EnableSiteWaf && a.Status == ActionStatus.Succeeded && a.ExpiresAt <= now)))
            .OrderBy(a => a.UpdatedAt).ThenBy(a => a.Id).Take(3).ToListAsync(ct);
        foreach (var action in actions)
        {
            action.UpdatedAt = now;
            if (action.Status == ActionStatus.Succeeded)
            {
                var original = action.Id.ToString("D");
                var existing = await db.Actions.AsNoTracking().Where(a => a.ServerId == action.ServerId &&
                    a.Kind == ActionKinds.DisableSiteWaf && a.Status == ActionStatus.Queued).Select(a => a.Params).ToListAsync(ct);
                if (existing.Any(p => p.GetValueOrDefault("revertsActionId") == original)) continue;
                var restore = new KellaAction
                {
                    OrganizationId = organizationId, ServerId = action.ServerId, IncidentId = action.IncidentId,
                    Kind = ActionKinds.DisableSiteWaf, Mode = ActionMode.Auto, Status = ActionStatus.Queued,
                    Label = "Restore Cloudflare rule state", Params = new(action.Params) { ["revertsActionId"] = original },
                };
                db.Actions.Add(restore);
                AddAudit(db, restore, "action.revert_requested");
                continue;
            }

            var enable = action.Kind == ActionKinds.EnableSiteWaf;
            var asset = Guid.TryParse(action.Params.GetValueOrDefault("assetId"), out var assetId)
                ? await db.Assets.AsNoTracking().SingleOrDefaultAsync(a => a.Id == assetId && a.ServerId == action.ServerId, ct)
                : null;
            var target = asset is null ? null : CloudflareSiteWaf.ConfiguredTarget(config, asset, action.Params.GetValueOrDefault("mode") ?? "");
            if (target is null || asset!.Identifier != action.Params.GetValueOrDefault("site") ||
                target.ZoneId != action.Params.GetValueOrDefault("zoneId") ||
                target.RulesetId != action.Params.GetValueOrDefault("rulesetId") ||
                target.RuleId != action.Params.GetValueOrDefault("ruleId"))
            {
                action.ResultJson = System.Text.Json.JsonSerializer.Serialize(new { Output = "Cloudflare target is no longer configured." });
                continue;
            }
            var expired = enable && action.ExpiresAt <= now;
            if (enable && action.Status == ActionStatus.Queued && expired)
            {
                Finish(db, action, false, "Cloudflare approval expired before delivery.");
                continue;
            }
            if (enable && !expired && (string.IsNullOrEmpty(action.ApprovedBy) ||
                organization.DisabledAt.HasValue || ActionPause.IsPaused(organization))) continue;
            if (enable && !expired && RulePolicy.Resolve(organization.Settings, "web.spike", asset!.WorkspaceId, asset.TenantId)
                is not (RulePolicy.Enforce or RulePolicy.ApprovalRequired)) continue;
            if (enable && !expired && !await db.Incidents.AnyAsync(i => i.Id == action.IncidentId && i.Status != IncidentStatus.Resolved &&
                i.TenantId == asset!.TenantId && i.WorkspaceId == asset.WorkspaceId &&
                i.Type == "web.spike:" + assetId.ToString("N"), ct)) continue;
            if (enable && action.Status == ActionStatus.Queued)
            {
                action.Status = ActionStatus.Sent;
                continue;
            }
            try
            {
                await waf.SetAsync(target, asset!, enable && !expired, ct);
                Finish(db, action, !expired, enable && !expired ? "Cloudflare rule enabled." : "Cloudflare rule restored.");
                if (!enable && Guid.TryParse(action.Params.GetValueOrDefault("revertsActionId"), out var original))
                {
                    var previous = await db.Actions.SingleOrDefaultAsync(a => a.Id == original && a.ServerId == action.ServerId &&
                        a.Kind == ActionKinds.EnableSiteWaf, ct);
                    if (previous is not null) previous.Status = ActionStatus.Reverted;
                }
            }
            catch (Exception ex) when (!ct.IsCancellationRequested &&
                ex is HttpRequestException or InvalidOperationException or System.Text.Json.JsonException or
                    KeyNotFoundException or OperationCanceledException)
            {
                action.ResultJson = System.Text.Json.JsonSerializer.Serialize(new { Output = "Cloudflare response unverified. Retry pending." });
                action.UpdatedAt = now;
            }
        }
        await db.SaveChangesAsync(ct);
        if (transaction is not null) await transaction.CommitAsync(ct);
    }

    private static void Finish(KellaDbContext db, KellaAction action, bool succeeded, string result)
    {
        action.Status = succeeded ? ActionStatus.Succeeded : ActionStatus.Failed;
        action.ExecutedAt = DateTimeOffset.UtcNow;
        action.ResultJson = System.Text.Json.JsonSerializer.Serialize(new { Output = result });
        AddAudit(db, action, succeeded ? "action.succeeded" : "action.failed");
    }

    private static void AddAudit(KellaDbContext db, KellaAction action, string verb) =>
        db.AuditLog.Add(new AuditEntry { OrganizationId = action.OrganizationId, ActorType = "system",
            ActorId = "cloudflare", Verb = verb, Target = $"action:{action.Id}" });
}
