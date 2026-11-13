using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public static class ProcessingEndpoints
{
    public static void MapProcessingEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/processing").RequireAuthorization()
            .AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();

        group.MapGet("", async (KellaDbContext db, CancellationToken ct) =>
        {
            var pending = db.EventReceipts.Where(r => r.ProcessedAt == null);
            var status = await pending.GroupBy(_ => 1).Select(g => new
            {
                Unpublished = g.Count(r => r.PublishedAt == null),
                AwaitingProcessing = g.Count(r => r.PublishedAt != null),
                OldestReceivedAt = (DateTimeOffset?)g.Min(r => r.ReceivedAt),
            }).SingleOrDefaultAsync(ct);
            var oldest = status?.OldestReceivedAt;
            return Results.Ok(new
            {
                Unpublished = status?.Unpublished ?? 0,
                AwaitingProcessing = status?.AwaitingProcessing ?? 0,
                OldestReceivedAt = oldest,
                OldestPendingSeconds = oldest is { } at ? Math.Max(0, (long)(DateTimeOffset.UtcNow - at).TotalSeconds) : 0,
            });
        });

        group.MapPost("/{id:guid}/replay", async (Guid id, KellaDbContext db, HttpContext http, IConfiguration config, CancellationToken ct) =>
        {
            if (!db.Database.IsNpgsql() || string.IsNullOrWhiteSpace(config["Nats:Url"]))
                return Results.Problem("Replay requires PostgreSQL and JetStream.", statusCode: 503);

            var receipt = await db.EventReceipts.AsNoTracking().SingleOrDefaultAsync(r => r.Id == id, ct);
            if (receipt is null) return Results.NotFound();
            // Wait beyond the default JetStream deduplication window and the consumer acknowledgement wait.
            var cutoff = DateTimeOffset.UtcNow.AddMinutes(-10);
            if (receipt.ProcessedAt != null || receipt.PublishedAt == null || receipt.PublishedAt > cutoff)
                return Results.Conflict();
            if (!await db.Events.AnyAsync(e => e.Id == id && e.Ts == receipt.EventTs, ct))
                return Results.NotFound();

            await using var transaction = await db.Database.BeginTransactionAsync(ct);
            var updated = await db.EventReceipts
                .Where(r => r.Id == id && r.ProcessedAt == null && r.PublishedAt == receipt.PublishedAt)
                .ExecuteUpdateAsync(setters => setters.SetProperty(r => r.PublishedAt, (DateTimeOffset?)null), ct);
            if (updated == 0) return Results.Conflict();
            TenantEndpoints.Audit(db, receipt.OrganizationId, http, "event.replay_requested", $"event:{id}");
            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
            return Results.Accepted();
        });
    }
}
