using System.Text.Json;
using Kella.Core.Ai;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Ai;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public static class IncidentAnalysisEndpoints
{
    public static void MapIncidentAnalysisEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/incidents/{id:guid}/analysis").RequireAuthorization().AddEndpointFilter<RequireOrgFilter>();
        group.MapGet("", GetAsync).WithMetadata(new ScopedDashboardRead());
        group.MapPost("/regenerate", RegenerateAsync).AddEndpointFilter<AdminFilter>().RequireRateLimiting("analysis");
    }

    private static async Task<IResult> GetAsync(Guid id, HttpContext http, OrgContext org, KellaDbContext db, CancellationToken ct)
    {
        var access = DashboardScope.From(http);
        if (!await db.Incidents.AsNoTracking().AnyAsync(i => i.Id == id &&
            (!access.WorkspaceId.HasValue || i.WorkspaceId == access.WorkspaceId) &&
            (!access.TenantId.HasValue || i.TenantId == access.TenantId), ct)) return Results.NotFound();
        var enabled = await EnabledAsync(org, db, ct);
        var job = await db.IncidentAnalysisJobs.AsNoTracking().SingleOrDefaultAsync(j => j.IncidentId == id, ct);
        var status = job?.Status.ToString() ?? (enabled ? "Pending" : "Disabled");
        var analysis = job is { Status: AnalysisStatus.Succeeded, AnalysisJson: not null }
            ? JsonSerializer.Deserialize<JsonElement>(job.AnalysisJson) : (JsonElement?)null;
        return Results.Ok(new { enabled, status, analysis, provider = job?.Provider, model = job?.Model,
            contextVersion = job?.ContextVersion, updatedAt = job?.UpdatedAt });
    }

    private static async Task<IResult> RegenerateAsync(Guid id, HttpContext http, OrgContext org, KellaDbContext db, CancellationToken ct)
    {
        var incident = await db.Incidents.AsNoTracking().SingleOrDefaultAsync(i => i.Id == id, ct);
        if (incident is null) return Results.NotFound();
        if (!await EnabledAsync(org, db, ct)) return Results.Conflict();
        var now = DateTimeOffset.UtcNow;
        var job = await db.IncidentAnalysisJobs.SingleOrDefaultAsync(j => j.IncidentId == id, ct);
        if (job is not null && (job.Status is AnalysisStatus.Running or AnalysisStatus.Pending ||
            job.ManuallyRequestedAt > now.AddMinutes(-1))) return Results.Conflict();
        if (job is null)
        {
            job = new IncidentAnalysisJob { OrganizationId = incident.OrganizationId, IncidentId = id };
            db.IncidentAnalysisJobs.Add(job);
        }
        IncidentAnalysisWorker.Reset(job, incident.Severity, incident.ReopenedAt, now);
        job.ManuallyRequestedAt = now;
        TenantEndpoints.Audit(db, incident.OrganizationId, http, "ai.regeneration_requested", $"incident:{id}");
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
        catch (DbUpdateException ex) when (ex.InnerException is Npgsql.PostgresException { SqlState: "23505" }) { return Results.Conflict(); }
        return Results.Accepted(value: new { status = "Pending" });
    }

    private static async Task<bool> EnabledAsync(OrgContext org, KellaDbContext db, CancellationToken ct)
    {
        var organization = await db.Organizations.AsNoTracking().SingleOrDefaultAsync(o => o.Id == org.OrganizationId, ct);
        return organization is not null && AiProviderSettings.Read(organization).Enabled;
    }
}
