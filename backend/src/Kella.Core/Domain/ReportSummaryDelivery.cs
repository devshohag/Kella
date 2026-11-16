namespace Kella.Core.Domain;

public sealed class ReportSummaryDelivery : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public Guid RecipientId { get; set; }
    public required string PeriodKey { get; set; }
    public required string RecipientEmail { get; set; }
    public required string Subject { get; set; }
    public required string Body { get; set; }
    public string Status { get; set; } = "pending";
    public int Attempts { get; set; }
    public DateTimeOffset? NextAttemptAt { get; set; }
}
