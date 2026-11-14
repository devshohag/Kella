namespace Kella.Core.Domain;

public sealed class MailboxCountry : IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public Guid ServerId { get; set; }
    public required string Scope { get; set; }
    public required string Mailbox { get; set; }
    public required string Country { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
}
