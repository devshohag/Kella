namespace Kella.Core.Domain;

public sealed class AuthSession : IOrgScoped
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public Guid OrganizationId { get; set; }
    public Guid UserId { get; init; }
    public Guid RefreshNonce { get; set; } = Guid.NewGuid();
    public DateTimeOffset ExpiresAt { get; init; }
    public DateTimeOffset? RevokedAt { get; set; }
}
