using Kella.Core.Domain;

namespace Kella.Core.Ai;

public enum AnalysisStatus { Pending, Running, Succeeded, Failed, Unsupported }

public sealed class IncidentAnalysisJob : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public Guid IncidentId { get; set; }
    public Severity SourceSeverity { get; set; }
    public DateTimeOffset? SourceReopenedAt { get; set; }
    public AnalysisStatus Status { get; set; }
    public int Attempts { get; set; }
    public DateTimeOffset? DueAt { get; set; }
    public DateTimeOffset? ClaimedAt { get; set; }
    public DateTimeOffset? ManuallyRequestedAt { get; set; }
    public string? Provider { get; set; }
    public string? Model { get; set; }
    public int ContextVersion { get; set; }
    public string? AnalysisJson { get; set; }
}
