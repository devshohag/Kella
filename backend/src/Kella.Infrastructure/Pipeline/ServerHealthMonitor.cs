using Kella.Core;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Pipeline;

/// <summary>
/// Tracks heartbeat freshness and opens one <c>server.down</c> incident per outage.
/// </summary>
public sealed class ServerHealthMonitor(
    IServiceScopeFactory scopes,
    IConfiguration config,
    ILogger<ServerHealthMonitor> log,
    TimeProvider? clock = null) : BackgroundService
{
    public TimeSpan CheckInterval => TimeSpan.FromSeconds(
        Math.Max(1, config.GetValue("Kella:Monitoring:CheckIntervalSeconds", 30)));

    public TimeSpan DownAfter => TimeSpan.FromSeconds(
        Math.Max(1, config.GetValue("Kella:Monitoring:DownAfterSeconds", 180)));

    public TimeSpan DegradedAfter => TimeSpan.FromSeconds(Math.Clamp(
        config.GetValue("Kella:Monitoring:DegradedAfterSeconds", 120), 0, Math.Max(0, DownAfter.TotalSeconds - 1)));

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(CheckInterval);
        while (await timer.WaitForNextTickAsync(ct))
        {
            try
            {
                var opened = await CheckOnceAsync(ct);
                if (opened > 0) log.LogWarning("Opened {Count} server.down incident(s)", opened);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                log.LogError(ex, "Server health check failed");
            }
        }
    }

    /// <summary>Runs one check across every organization. Returns the number of incidents opened.</summary>
    public async Task<int> CheckOnceAsync(CancellationToken ct)
    {
        List<Guid> organizations;
        using (var scope = scopes.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            organizations = await db.Organizations.Where(o => o.DisabledAt == null).Select(o => o.Id).ToListAsync(ct);
        }

        var now = (clock ?? TimeProvider.System).GetUtcNow();
        var cutoff = now - DownAfter;
        var warningCutoff = now - DegradedAfter;
        var opened = 0;

        foreach (var organizationId in organizations)
        {
            using var scope = scopes.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var router = scope.ServiceProvider.GetRequiredService<IAlertRouter>();

            var candidates = await db.Servers.Where(s =>
                (s.Status == ServerStatus.Online && (s.LastHeartbeatAt ?? s.CreatedAt) <= warningCutoff) ||
                (s.Status == ServerStatus.Pending && ((s.LastHeartbeatAt ?? s.CreatedAt) <= warningCutoff || s.LastHeartbeatAt != null)) ||
                (s.Status == ServerStatus.Degraded && ((s.LastHeartbeatAt ?? s.CreatedAt) <= cutoff || s.LastHeartbeatAt > warningCutoff)) ||
                (s.Status == ServerStatus.Offline && s.LastHeartbeatAt > warningCutoff))
                .ToListAsync(ct);

            foreach (var server in candidates)
            {
                var heartbeat = server.LastHeartbeatAt;
                var reference = heartbeat ?? server.CreatedAt;
                var status = reference <= cutoff ? ServerStatus.Offline :
                    reference <= warningCutoff ? ServerStatus.Degraded : ServerStatus.Online;
                if (status == server.Status) continue;
                var paused = server.PausedUntil is { } until && until > now;
                server.Status = status;
                server.UpdatedAt = now;
                if (status != ServerStatus.Offline)
                {
                    var recovered = new List<Incident>();
                    if (status == ServerStatus.Online && heartbeat is { } fresh)
                    {
                        recovered = await db.Incidents.Where(i => i.ServerId == server.Id && i.Subtype == "server.down" &&
                            i.Status != IncidentStatus.Resolved).ToListAsync(ct);
                        foreach (var recovery in recovered)
                        {
                            recovery.Status = IncidentStatus.Resolved;
                            recovery.ResolvedAt = now;
                            recovery.UpdatedAt = now;
                            recovery.Summary += $"\nHeartbeat received for {fresh:u}.";
                            db.AuditLog.Add(new AuditEntry
                            {
                                OrganizationId = organizationId, ActorType = "system", ActorId = "server.down",
                                Verb = "incident.resolved", Target = $"incident:{recovery.Id}",
                                DataJson = System.Text.Json.JsonSerializer.Serialize(new { heartbeatAt = fresh }),
                            });
                        }
                    }
                    try { await db.SaveChangesAsync(ct); }
                    catch (DbUpdateConcurrencyException) { db.ChangeTracker.Clear(); continue; }
                    foreach (var recovery in recovered) await router.RouteAsync(recovery, ct);
                    continue;
                }

                var alreadyOpen = await db.Incidents.AnyAsync(i =>
                    i.ServerId == server.Id &&
                    i.Subtype == "server.down" &&
                    i.Status != IncidentStatus.Resolved, ct);
                if (alreadyOpen || paused)
                {
                    try { await db.SaveChangesAsync(ct); }
                    catch (DbUpdateConcurrencyException) { db.ChangeTracker.Clear(); }
                    continue;
                }

                var incident = new Incident
                {
                    OrganizationId = organizationId,
                    ServerId = server.Id,
                    Type = "server",
                    Subtype = "server.down",
                    Severity = Severity.Down,
                    Title = $"Server {server.Name} stopped reporting",
                    Summary = heartbeat is { } last
                        ? $"No heartbeat from {server.Name} since {last:u}."
                        : $"No heartbeat received from {server.Name}.",
                    OpenedAt = now,
                };
                db.Findings.Add(new Finding
                {
                    OrganizationId = organizationId,
                    RuleCode = "server.down",
                    ServerId = server.Id,
                    Severity = Severity.Down,
                    Title = incident.Title,
                    Summary = incident.Summary,
                    Evidence = new()
                    {
                        ["server"] = server.Name,
                        ["lastSeenAt"] = server.LastSeenAt?.ToString("O") ?? "",
                        ["lastHeartbeatAt"] = heartbeat?.ToString("O") ?? "",
                    },
                    FirstSeen = now,
                    LastSeen = now,
                    IncidentId = incident.Id,
                });
                db.AuditLog.Add(new AuditEntry
                {
                    OrganizationId = organizationId,
                    ActorType = "system",
                    ActorId = "server.down",
                    Verb = "incident.opened",
                    Target = $"incident:{incident.Id}",
                });
                try { await IncidentNumberAllocator.SaveIncidentWithRetryAsync(db, incident, ct); }
                catch (DbUpdateConcurrencyException) { db.ChangeTracker.Clear(); continue; }

                log.LogWarning("INC-{Number}: {Title}", incident.Number, incident.Title);
                await router.RouteAsync(incident, ct);
                opened++;
            }
        }

        return opened;
    }
}
