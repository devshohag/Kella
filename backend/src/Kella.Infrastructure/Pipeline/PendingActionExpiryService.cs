using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Pipeline;

public sealed class PendingActionExpiryService(
    IServiceScopeFactory scopes, ILogger<PendingActionExpiryService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        do
        {
            try { await ExpireOnceAsync(ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                logger.LogError(ex, "Pending action expiry check failed");
            }
        } while (await timer.WaitForNextTickAsync(ct));
    }

    public async Task<int> ExpireOnceAsync(CancellationToken ct)
    {
        using var discovery = scopes.CreateScope();
        var organizations = await discovery.ServiceProvider.GetRequiredService<KellaDbContext>().Organizations
            .Where(o => o.DisabledAt == null).Select(o => o.Id).ToListAsync(ct);
        var now = DateTimeOffset.UtcNow;
        var count = 0;
        foreach (var organization in organizations)
        {
            using var scope = scopes.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organization);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var expired = await db.Actions.Where(a => a.Status == ActionStatus.PendingApproval && a.ExpiresAt <= now)
                .OrderBy(a => a.ExpiresAt).ThenBy(a => a.Id).Take(250).ToListAsync(ct);
            foreach (var action in expired)
            {
                action.Status = ActionStatus.Expired;
                action.UpdatedAt = now;
                db.AuditLog.Add(new AuditEntry
                {
                    OrganizationId = organization,
                    ActorType = "system",
                    ActorId = "pending-action-expiry",
                    Verb = "action.expired",
                    Target = $"action:{action.Id}",
                    Ts = now,
                });
            }
            try
            {
                await db.SaveChangesAsync(ct);
                count += expired.Count;
            }
            catch (DbUpdateConcurrencyException)
            {
                // The batch is rolled back. The next sweep picks up any rows still pending.
                logger.LogDebug("Pending action status changed during expiry for {OrganizationId}", organization);
            }
        }
        return count;
    }
}
