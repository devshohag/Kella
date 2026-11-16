using System.Text.Json;
using Kella.Core;
using Kella.Core.Ai;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Ai;

public sealed class IncidentAnalysisWorker(IServiceScopeFactory scopes, IAiProviderFactory providers,
    ILogger<IncidentAnalysisWorker> log) : BackgroundService
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(20));
        while (await timer.WaitForNextTickAsync(ct))
        {
            try { await ProcessOnceAsync(ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogWarning("Incident analysis sweep failed ({ExceptionType}).", ex.GetType().Name);
            }
        }
    }

    public async Task ProcessOnceAsync(CancellationToken ct)
    {
        using var discovery = scopes.CreateScope();
        var organizations = await discovery.ServiceProvider.GetRequiredService<KellaDbContext>().Organizations
            .AsNoTracking().Where(o => o.DisabledAt == null).ToListAsync(ct);
        foreach (var organization in organizations)
        {
            var settings = AiProviderSettings.Read(organization);
            if (!settings.Enabled) continue;
            using var scope = scopes.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organization.Id);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var context = scope.ServiceProvider.GetRequiredService<IncidentContextBuilder>();
            var now = DateTimeOffset.UtcNow;
            await EnsureJobsAsync(db, organization.Id, now, ct);
            var leaseExpired = now.AddMinutes(-3);
            var ids = await db.IncidentAnalysisJobs.AsNoTracking()
                .Where(j => (j.Status == AnalysisStatus.Pending && j.DueAt <= now) ||
                    (j.Status == AnalysisStatus.Running && j.ClaimedAt <= leaseExpired) ||
                    (j.Status == AnalysisStatus.Unsupported && j.DueAt <= now))
                .OrderBy(j => j.DueAt).ThenBy(j => j.Id).Take(3).Select(j => j.Id).ToListAsync(ct);
            foreach (var id in ids)
                await ProcessJobAsync(db, context, organization, settings, id, ct);
        }
    }

    private static async Task EnsureJobsAsync(KellaDbContext db, Guid org, DateTimeOffset now, CancellationToken ct)
    {
        var queued = await (from incident in db.Incidents.AsNoTracking()
            join job in db.IncidentAnalysisJobs.AsNoTracking() on incident.Id equals job.IncidentId into jobs
            from job in jobs.DefaultIfEmpty()
            where job == null || ((job.SourceSeverity < incident.Severity || job.SourceReopenedAt != incident.ReopenedAt) &&
                job.Status != AnalysisStatus.Running)
            orderby incident.Severity descending, incident.OpenedAt descending, incident.Id
            select new { incident.Id, incident.Severity, incident.ReopenedAt, JobId = job == null ? (Guid?)null : job.Id })
            .Take(20).ToListAsync(ct);
        foreach (var incident in queued)
        {
            var job = incident.JobId is Guid existingId ? await db.IncidentAnalysisJobs.FindAsync([existingId], ct) : null;
            if (job is null)
            {
                job = new IncidentAnalysisJob { OrganizationId = org, IncidentId = incident.Id };
                db.IncidentAnalysisJobs.Add(job);
            }
            if (job.Status == AnalysisStatus.Running) continue;
            Reset(job, incident.Severity, incident.ReopenedAt, now);
        }
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateConcurrencyException) { }
        catch (DbUpdateException ex) when (ex.InnerException is Npgsql.PostgresException { SqlState: "23505" }) { }
        db.ChangeTracker.Clear();
    }

    public static void Reset(IncidentAnalysisJob job, Severity severity, DateTimeOffset? reopenedAt, DateTimeOffset now)
    {
        job.SourceSeverity = severity;
        job.SourceReopenedAt = reopenedAt;
        job.Status = AnalysisStatus.Pending;
        job.Attempts = 0;
        job.ClaimedAt = null;
        job.DueAt = now;
        job.Provider = null;
        job.Model = null;
        job.AnalysisJson = null;
        job.UpdatedAt = now;
    }

    private async Task ProcessJobAsync(KellaDbContext db, IncidentContextBuilder context, Organization organization,
        AiProviderSettings settings, Guid id, CancellationToken ct)
    {
        var job = await db.IncidentAnalysisJobs.SingleOrDefaultAsync(j => j.Id == id, ct);
        if (job is null) return;
        var now = DateTimeOffset.UtcNow;
        if (job.DueAt > now || job.Status is AnalysisStatus.Failed or AnalysisStatus.Succeeded ||
            (job.Status == AnalysisStatus.Running && job.ClaimedAt > now.AddMinutes(-3)))
        {
            db.Entry(job).State = EntityState.Detached;
            return;
        }
        if (job.Status == AnalysisStatus.Running && job.Attempts >= 3)
        {
            job.Status = AnalysisStatus.Failed;
            job.ClaimedAt = null;
            job.DueAt = null;
            job.UpdatedAt = now;
            await SaveJobAsync(db, job, ct);
            return;
        }
        var provider = providers.Create(organization, settings);
        if (provider is null)
        {
            job.Status = AnalysisStatus.Unsupported;
            job.DueAt = now.AddMinutes(10);
            job.UpdatedAt = now;
            await SaveJobAsync(db, job, ct);
            return;
        }

        job.Status = AnalysisStatus.Running;
        job.ClaimedAt = now;
        job.UpdatedAt = now;
        job.Provider = provider.Name;
        job.Model = settings.Model;
        job.ContextVersion = IncidentContextBuilder.Version;
        job.Attempts++;
        if (!await SaveJobAsync(db, job, ct)) return;
        db.Attach(job);

        try
        {
            var scope = await db.Incidents.AsNoTracking().Where(i => i.Id == job.IncidentId)
                .Select(i => new IncidentContextScope(i.OrganizationId, i.WorkspaceId, i.TenantId)).SingleOrDefaultAsync(ct);
            var pack = scope is null ? null : await context.BuildAsync(job.IncidentId, scope, ct);
            if (pack is null) throw new AiProviderException(false);
            var response = await provider.AnalyzeIncidentAsync(pack.ToProviderJson(), organization.Language == "bn" ? "bn" : "en", ct);
            job.Status = AnalysisStatus.Succeeded;
            job.AnalysisJson = JsonSerializer.Serialize(ValidateEvidence(response, pack), Json);
            job.DueAt = null;
        }
        catch (AiProviderException ex)
        {
            var retry = ex.Transient && job.Attempts < 3;
            job.Status = retry ? AnalysisStatus.Pending : AnalysisStatus.Failed;
            job.DueAt = retry ? DateTimeOffset.UtcNow.AddMinutes(job.Attempts * 2) : null;
        }
        job.ClaimedAt = null;
        job.UpdatedAt = DateTimeOffset.UtcNow;
        await SaveJobAsync(db, job, ct);
    }

    internal static AiAnalysis ValidateEvidence(AiAnalysis analysis, IncidentContext context)
    {
        var references = context.Evidence.Select(e => e.Reference).Concat(context.Actions.Select(a => a.Reference))
            .ToHashSet(StringComparer.Ordinal);
        if (analysis.EvidenceReferences is not { Count: <= 12 } evidence || evidence.Any(r => !references.Contains(r)) ||
            evidence.Distinct(StringComparer.Ordinal).Count() != evidence.Count)
            throw new AiProviderException(false);
        // Cite available facts. Empty context can legitimately support an explanation of missing evidence.
        if (references.Count > 0 && evidence.Count == 0) throw new AiProviderException(false);
        return analysis;
    }

    private static async Task<bool> SaveJobAsync(KellaDbContext db, IncidentAnalysisJob job, CancellationToken ct)
    {
        try { await db.SaveChangesAsync(ct); return true; }
        catch (DbUpdateConcurrencyException) { return false; }
        finally { db.Entry(job).State = EntityState.Detached; }
    }
}
