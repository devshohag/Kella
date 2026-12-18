using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Pipeline;

/// <summary>
/// Lite history retention (step L2): deletes events older than each
/// organization's plan retention. Organizations without a plan row (Full
/// edition) are untouched; the partition retention script covers them.
/// </summary>
public sealed class PlanRetentionService(
    IServiceScopeFactory scopes,
    IConfiguration config,
    ILogger<PlanRetentionService> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var interval = TimeSpan.FromHours(Math.Max(1, config.GetValue("Kella:Lite:RetentionCheckHours", 24)));
        using var timer = new PeriodicTimer(interval);
        while (await timer.WaitForNextTickAsync(ct))
        {
            try
            {
                var deleted = await CheckOnceAsync(ct);
                if (deleted > 0) log.LogInformation("Plan retention deleted {Count} expired event(s)", deleted);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                log.LogError(ex, "Plan retention check failed");
            }
        }
    }

    public async Task<int> CheckOnceAsync(CancellationToken ct = default)
    {
        List<(Guid OrganizationId, int RetentionDays)> plans;
        using (var scope = scopes.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            // Plan rows are read per organization below; enumerate ids without
            // an org scope by reading organizations first.
            var organizationIds = await db.Organizations
                .Where(o => o.DisabledAt == null).Select(o => o.Id).ToListAsync(ct);
            plans = [];
            foreach (var organizationId in organizationIds)
            {
                using var orgScope = scopes.CreateScope();
                orgScope.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
                var orgDb = orgScope.ServiceProvider.GetRequiredService<KellaDbContext>();
                var plan = await orgDb.PlanLimits.AsNoTracking()
                    .FirstOrDefaultAsync(p => p.OrganizationId == organizationId, ct);
                if (plan is not null && plan.RetentionDays > 0)
                    plans.Add((organizationId, plan.RetentionDays));
            }
        }

        var deleted = 0;
        var now = DateTimeOffset.UtcNow;
        foreach (var (organizationId, retentionDays) in plans)
        {
            using var scope = scopes.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var cutoff = now.AddDays(-retentionDays);
            while (true)
            {
                var expired = await db.Events.Where(e => e.Ts < cutoff)
                    .OrderBy(e => e.Ts).Take(5000).ToListAsync(ct);
                if (expired.Count == 0) break;
                db.Events.RemoveRange(expired);
                deleted += await db.SaveChangesAsync(ct);
                if (expired.Count < 5000) break;
            }
        }
        return deleted;
    }
}
