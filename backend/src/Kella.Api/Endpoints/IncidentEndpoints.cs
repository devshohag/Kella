using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public sealed record IncidentUpdate(string Operation, DateTimeOffset UpdatedAt, Guid? AssignedToId = null);

public static class IncidentEndpoints
{
    public static void MapIncidentEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/incidents").RequireAuthorization().AddEndpointFilter<RequireOrgFilter>();
        group.MapGet("/responders", async (KellaDbContext db, CancellationToken ct) => await db.Users.AsNoTracking()
            .Where(u => u.Role != UserRole.Viewer && u.WorkspaceAccessId == null && u.TenantAccessId == null)
            .OrderBy(u => u.Name).Take(250).Select(u => new { u.Id, u.Name }).ToListAsync(ct)).AddEndpointFilter<ResponderFilter>();
        group.MapPost("/{id:guid}/lifecycle", UpdateAsync).AddEndpointFilter<ResponderFilter>();
    }

    private static async Task<IResult> UpdateAsync(Guid id, IncidentUpdate input, KellaDbContext db, HttpContext http,
        IAlertRouter alerts, CancellationToken ct)
    {
        var incident = await db.Incidents.SingleOrDefaultAsync(i => i.Id == id, ct);
        if (incident is null) return Results.NotFound();
        if (incident.UpdatedAt != input.UpdatedAt) return Results.Conflict();
        var actor = http.User.FindFirst("sub")?.Value ?? "development";
        var now = DateTimeOffset.UtcNow;
        switch (input.Operation)
        {
            case "acknowledge":
                if (!IncidentOperations.Acknowledge(db, incident, actor, "dashboard", now)) return Results.Conflict();
                break;
            case "assign":
                if (input.AssignedToId is Guid assignee && !await db.Users.AnyAsync(u => u.Id == assignee &&
                    u.Role != UserRole.Viewer && u.WorkspaceAccessId == null && u.TenantAccessId == null, ct)) return Results.BadRequest();
                if (incident.AssignedToId == input.AssignedToId) return Results.NoContent();
                incident.AssignedToId = input.AssignedToId;
                IncidentOperations.Record(db, incident, "assigned", actor, "dashboard", now, input.AssignedToId);
                break;
            case "contain" when incident.Status == IncidentStatus.Open:
                incident.Status = IncidentStatus.Contained;
                incident.ContainedAt = now;
                IncidentOperations.Record(db, incident, "contained", actor, "dashboard", now);
                break;
            case "resolve" when incident.Status != IncidentStatus.Resolved:
                incident.Status = IncidentStatus.Resolved;
                incident.ResolvedAt = now;
                IncidentOperations.Record(db, incident, "resolved", actor, "dashboard", now);
                break;
            case "reopen" when incident.Status == IncidentStatus.Resolved:
                incident.Status = IncidentStatus.Open;
                incident.ResolvedAt = null;
                incident.ContainedAt = null;
                incident.AcknowledgedAt = null;
                incident.AcknowledgedBy = null;
                incident.ReopenedAt = now;
                IncidentOperations.Record(db, incident, "reopened", actor, "dashboard", now);
                break;
            case "contain" or "resolve" or "reopen":
                return Results.Conflict();
            default:
                return Results.BadRequest();
        }
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
        if (input.Operation == "reopen") await alerts.RouteAsync(incident, ct);
        return Results.NoContent();
    }
}
