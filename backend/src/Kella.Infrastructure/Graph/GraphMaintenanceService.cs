using System.Text.Json;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Graph;

/// <summary>
/// Reconciles the graph of every organization with the Risk Map enabled every ten minutes, and
/// deletes graph data of disabled organizations (G1.5, G1.6). Changes are audited.
/// </summary>
public sealed class GraphMaintenanceService(IServiceScopeFactory scopes, GraphInventory inventory,
    ILogger<GraphMaintenanceService> log, IServiceProvider services, GraphOptions options) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(10);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await RunOnceAsync(ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogError(ex, "Graph reconciliation failed"); }
            try { await Task.Delay(Interval, ct); } catch (OperationCanceledException) { break; }
        }
    }

    public async Task RunOnceAsync(CancellationToken ct)
    {
        List<(Guid Id, bool Enabled, bool Disabled, bool NeverSet)> organizations;
        using (var discovery = scopes.CreateScope())
        {
            var db = discovery.ServiceProvider.GetRequiredService<KellaDbContext>();
            organizations = (await db.Organizations.IgnoreQueryFilters().AsNoTracking()
                    .Select(o => new { o.Id, o.Settings, o.DisabledAt }).ToListAsync(ct))
                .Select(o => (o.Id, GraphOptions.Enabled(o.Settings) || (options.EnabledByDefault && GraphOptions.NeverSet(o.Settings)),
                    o.DisabledAt.HasValue, NeverSet: GraphOptions.NeverSet(o.Settings))).ToList();
        }
        foreach (var organization in organizations)
        {
            if (organization.Disabled) await PurgeAsync(organization.Id, ct);
            else if (organization.Enabled)
            {
                if (options.EnabledByDefault && organization.NeverSet) await EnableByDefaultAsync(organization.Id, ct);
                await ReconcileAsync(organization.Id, "system", "graph-maintenance", ct);
            }
        }
    }

    /// <summary>Turns the Risk Map on for an organization that never chose, and audits it.</summary>
    private async Task EnableByDefaultAsync(Guid organizationId, CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var organization = await db.Organizations.SingleAsync(o => o.Id == organizationId, ct);
        if (!GraphOptions.NeverSet(organization.Settings)) return;
        organization.Settings = new(organization.Settings) { [GraphOptions.EnabledSetting] = "true" };
        db.AuditLog.Add(new AuditEntry
        {
            OrganizationId = organizationId, ActorType = "system", ActorId = "graph-maintenance",
            Verb = "graph.enabled", Target = $"organization:{organizationId}",
            DataJson = JsonSerializer.Serialize(new { reason = "enabled_by_default" }),
        });
        await db.SaveChangesAsync(ct);
    }

    /// <summary>Backfills or repairs one organization's graph and audits any change.</summary>
    public async Task<GraphInventory.Result> ReconcileAsync(Guid organizationId, string actorType, string actorId, CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var firstRun = !await db.GraphStates.IgnoreQueryFilters().AnyAsync(s => s.OrganizationId == organizationId && s.BackfilledAt != null, ct);
        var result = await inventory.ReconcileAsync(db, organizationId, DateTimeOffset.UtcNow, ct);
        if (firstRun || result.Changed)
            db.AuditLog.Add(new AuditEntry
            {
                OrganizationId = organizationId, ActorType = actorType, ActorId = actorId,
                Verb = firstRun ? "graph.backfilled" : "graph.reconciled", Target = $"organization:{organizationId}",
                DataJson = JsonSerializer.Serialize(result),
            });
        await db.SaveChangesAsync(ct);
        await AnalyseAsync(db, organizationId, ct);
        return result;
    }

    /// <summary>Recomputes the materialized analysis and persists new graph-rule findings.</summary>
    private async Task AnalyseAsync(KellaDbContext db, Guid organizationId, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var organization = await db.Organizations.IgnoreQueryFilters().AsNoTracking().SingleAsync(o => o.Id == organizationId, ct);
        await new GraphVulnerabilities(db).VerifyFixesAsync(organizationId, now, ct);
        if (services.GetService<Aws.IAwsInventorySource>() is { } aws)
            await Aws.GraphCloud.CollectAsync(db, aws, organization, now, force: false, ct);
        await db.SaveChangesAsync(ct);
        await GraphRollups.ComputeAsync(db, organizationId, now, ct);
        var engine = services.GetService<Pipeline.RuleEngineService>();
        var findings = engine is null ? [] : await GraphRollups.EvaluateRulesAsync(db, organization, now, ct);
        await db.SaveChangesAsync(ct);
        foreach (var finding in findings) await engine!.PersistMatchAsync(finding.Event, finding.Match, ct);
    }

    private async Task PurgeAsync(Guid organizationId, CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var deleted = await GraphInventory.DeleteAsync(db, organizationId, ct);
        if (deleted == 0) return;
        db.AuditLog.Add(new AuditEntry
        {
            OrganizationId = organizationId, ActorType = "system", ActorId = "graph-maintenance",
            Verb = "graph.purged", Target = $"organization:{organizationId}",
            DataJson = JsonSerializer.Serialize(new { deleted }),
        });
        await db.SaveChangesAsync(ct);
    }
}
