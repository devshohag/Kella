using Kella.Core;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Pipeline;

public sealed class EventReceiptPublisher(IServiceScopeFactory scopes, IEventBus bus, ILogger<EventReceiptPublisher> logger)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(250));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try { await PublishPendingAsync(stoppingToken); }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogError(ex, "Event publication failed. Pending receipts will be retried.");
            }
        }
    }

    public async Task PublishPendingAsync(CancellationToken ct)
    {
        using var discovery = scopes.CreateScope();
        var organizations = await discovery.ServiceProvider.GetRequiredService<KellaDbContext>().Organizations
            .Where(o => o.DisabledAt == null).Select(o => o.Id).ToListAsync(ct);
        foreach (var organization in organizations)
        {
            using var scope = scopes.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organization);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var pending = await (from receipt in db.EventReceipts
                join evt in db.Events on new { receipt.Id, Ts = receipt.EventTs } equals new { evt.Id, evt.Ts }
                where receipt.PublishedAt == null
                orderby receipt.ReceivedAt, evt.Ts, evt.Id
                select new { receipt, evt }).Take(1000).ToListAsync(ct);
            foreach (var item in pending)
            {
                await bus.PublishAsync(item.evt, ct);
                item.receipt.PublishedAt = DateTimeOffset.UtcNow;
            }
            await db.SaveChangesAsync(ct);
        }
    }
}
