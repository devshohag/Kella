using Kella.Core.Events;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Pipeline;

public sealed class HostMetricsExportService(
    IServiceScopeFactory scopes, VictoriaHostMetrics target, ILogger<HostMetricsExportService> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        while (await timer.WaitForNextTickAsync(ct))
        {
            try { await ExportPendingAsync(ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogWarning(ex, "Host metrics export failed. Pending heartbeat receipts will be retried.");
            }
        }
    }

    public async Task ExportPendingAsync(CancellationToken ct)
    {
        using var discovery = scopes.CreateScope();
        var organizations = await discovery.ServiceProvider.GetRequiredService<KellaDbContext>().Organizations
            .Where(o => o.DisabledAt == null).Select(o => o.Id).ToListAsync(ct);
        var cutoff = DateTimeOffset.UtcNow.AddDays(-30);
        foreach (var organization in organizations)
        {
            using var scope = scopes.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organization);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var pending = await (from receipt in db.EventReceipts
                join evt in db.Events on new { receipt.Id, Ts = receipt.EventTs } equals new { evt.Id, evt.Ts }
                where receipt.MetricsExportedAt == null && receipt.EventTs >= cutoff && evt.Type == EventTypes.ServerHeartbeat
                orderby receipt.EventTs, receipt.Id
                select new { receipt, evt }).Take(100).ToListAsync(ct);
            foreach (var item in pending)
            {
                await target.WriteAsync(item.evt, ct);
                item.receipt.MetricsExportedAt = DateTimeOffset.UtcNow;
                await db.SaveChangesAsync(ct);
            }
        }
    }
}
