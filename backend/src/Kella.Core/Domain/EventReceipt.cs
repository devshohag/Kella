namespace Kella.Core.Domain;

public sealed class EventReceipt : IOrgScoped
{
    public Guid Id { get; init; }
    public Guid OrganizationId { get; set; }
    public DateTimeOffset EventTs { get; init; }
    public DateTimeOffset ReceivedAt { get; init; }
    public int SchemaVersion { get; init; }
    public string? Platform { get; init; }
    public DateTimeOffset? PublishedAt { get; set; }
    public DateTimeOffset? ProcessedAt { get; set; }
    public DateTimeOffset? MetricsExportedAt { get; set; }
}
