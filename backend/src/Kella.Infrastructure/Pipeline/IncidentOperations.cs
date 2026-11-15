using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using System.Text.Json;

namespace Kella.Infrastructure.Pipeline;

public static class IncidentOperations
{
    public static bool Acknowledge(KellaDbContext db, Incident incident, string actor, string source, DateTimeOffset now)
    {
        if (incident.Status == IncidentStatus.Resolved || incident.AcknowledgedAt.HasValue) return false;
        incident.AcknowledgedAt = now;
        incident.AcknowledgedBy = actor;
        Record(db, incident, "acknowledged", actor, source, now);
        return true;
    }

    public static void Record(KellaDbContext db, Incident incident, string operation, string actor, string source, DateTimeOffset now, Guid? assignee = null)
    {
        incident.UpdatedAt = now;
        db.AuditLog.Add(new AuditEntry
        {
            OrganizationId = incident.OrganizationId, ActorType = "user", ActorId = actor,
            Verb = $"incident.{operation}", Target = $"incident:{incident.Id}", Ts = now,
            DataJson = JsonSerializer.Serialize(new { source, assignee })
        });
    }
}
