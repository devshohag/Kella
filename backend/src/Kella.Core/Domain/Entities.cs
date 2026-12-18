namespace Kella.Core.Domain;

/// <summary>Every organization-owned row implements this so the DbContext can filter by organization.</summary>
public interface IOrgScoped
{
    Guid OrganizationId { get; set; }
}

public abstract class Entity
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class Organization : Entity
{
    public DateTimeOffset? DisabledAt { get; set; }
    public required string Name { get; set; }
    public string Plan { get; set; } = "free";
    public string Language { get; set; } = "en";
    public Dictionary<string, string> Settings { get; set; } = [];
}

public enum UserRole { Owner, Admin, Responder, Viewer }

public sealed class User : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public required string Email { get; set; }
    public required string Name { get; set; }
    public string PasswordHash { get; set; } = "";
    public UserRole Role { get; set; } = UserRole.Viewer;
    public Guid? WorkspaceAccessId { get; set; }
    public Guid? TenantAccessId { get; set; }
    /// <summary>Base32 TOTP secret. Null until the user completes two-factor setup.</summary>
    public string? TotpSecret { get; set; }
    public int FailedLoginCount { get; set; }
    public DateTimeOffset? LockoutUntil { get; set; }
    public string? Phone { get; set; }
    public string? TelegramChatId { get; set; }
    /// <summary>Email verification (direct Lite signup). A pending token hash
    /// with no verified timestamp means unverified: agent enrollment is blocked.
    /// Legacy and AppSumo accounts have no pending token and are treated verified.</summary>
    public DateTimeOffset? EmailVerifiedAt { get; set; }
    public string? EmailVerifyTokenHash { get; set; }
    public DateTimeOffset? EmailVerifyExpiresAt { get; set; }
    public DateTimeOffset? EmailVerifySentAt { get; set; }
    public bool EmailVerificationPending => EmailVerifyTokenHash is not null && EmailVerifiedAt is null;
}

public enum ServerStatus { Pending, Online, Offline, Disabled, Degraded }

public sealed class Server : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public required string Name { get; set; }
    public string Hostname { get; set; } = "";
    public string? PublicIp { get; set; }
    public string Os { get; set; } = "";
    public int CpuCount { get; set; }
    public int RamMb { get; set; }
    public string AgentVersion { get; set; } = "";
    /// <summary>SHA-256 hex of the agent token. The token itself is never stored.</summary>
    public string KeyHash { get; set; } = "";
    public ServerStatus Status { get; set; } = ServerStatus.Pending;
    public DateTimeOffset? LastSeenAt { get; set; }
    public DateTimeOffset? LastHeartbeatAt { get; set; }
    public List<string> Detected { get; set; } = [];
    public List<string> Guards { get; set; } = [];
    public Dictionary<string, string> Capabilities { get; set; } = [];
    /// <summary>Maintenance window (Phase E): while in the future, no new incidents/alerts for this server.</summary>
    public DateTimeOffset? PausedUntil { get; set; }
    /// <summary>systemd units currently in failed state, from the agent snapshot (Phase E).</summary>
    public List<string> FailedServices { get; set; } = [];
    public DateTimeOffset? ServicesCheckedAt { get; set; }
    /// <summary>JSON array of {name,image,state,restarts} from the agent Docker snapshot (Phase E).</summary>
    public string ContainersJson { get; set; } = "[]";
    public DateTimeOffset? ContainersCheckedAt { get; set; }
    /// <summary>JSON array of {name,version} key packages from the agent (CVE Watch).</summary>
    public string SoftwareJson { get; set; } = "[]";
    public DateTimeOffset? SoftwareCheckedAt { get; set; }
    /// <summary>JSON array of current CVE exposures with incident ids (CVE Watch state).</summary>
    public string CveExposuresJson { get; set; } = "[]";
    public DateTimeOffset? CveCheckedAt { get; set; }
}

public sealed class EnrollmentKey : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public required string KeyHash { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public int UsesLeft { get; set; } = 1;
}

public sealed class Tenant : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public required string Name { get; set; }
    public string? ExternalRef { get; set; }
    public string? ContactEmail { get; set; }
    public string? ContactPhone { get; set; }
    public string Plan { get; set; } = "free";
    public string Status { get; set; } = "active";
}

public sealed class Workspace : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public required string Name { get; set; }
}

public enum AssetKind { Domain, Mailbox, Site, SipTrunk, Database, Container }

public sealed class Asset : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public Guid? TenantId { get; set; }
    public Guid? WorkspaceId { get; set; }
    public Guid? ServerId { get; set; }
    public AssetKind Kind { get; set; }
    /// <summary>e.g. "rahmantraders.com", "billing@rahmantraders.com", "shop.example.com".</summary>
    public required string Identifier { get; set; }
    public Dictionary<string, string> Meta { get; set; } = [];
}

public enum Severity { Info, Warning, Critical, Down }

public sealed class KellaEvent : IOrgScoped
{
    public Guid? WorkspaceId { get; set; }
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public Guid OrganizationId { get; set; }
    public Guid ServerId { get; set; }
    public Guid? TenantId { get; set; }
    public Guid? AssetId { get; set; }
    public DateTimeOffset Ts { get; set; }
    public required string Module { get; set; }
    public required string Type { get; set; }
    public Severity Severity { get; set; }
    public string? SourceIp { get; set; }
    public Dictionary<string, string> Attrs { get; set; } = [];
}

public enum IncidentStatus { Open, Contained, Resolved }

public sealed class Incident : Entity, IOrgScoped
{
    public Guid? WorkspaceId { get; set; }
    public Guid OrganizationId { get; set; }
    public int Number { get; set; }
    public Guid? TenantId { get; set; }
    public Guid? ServerId { get; set; }
    public required string Type { get; set; }
    /// <summary>Exact rule/marker that opened the incident, e.g. <c>server.down</c> (SPEC §9).</summary>
    public string? Subtype { get; set; }
    public Severity Severity { get; set; }
    public IncidentStatus Status { get; set; } = IncidentStatus.Open;
    public required string Title { get; set; }
    public string Summary { get; set; } = "";
    public DateTimeOffset OpenedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ContainedAt { get; set; }
    public DateTimeOffset? ResolvedAt { get; set; }
    public DateTimeOffset? AcknowledgedAt { get; set; }
    public string? AcknowledgedBy { get; set; }
    public Guid? AssignedToId { get; set; }
    public DateTimeOffset? ReopenedAt { get; set; }
    /// <summary>Unacknowledged-critical reminders sent so far (Phase E).</summary>
    public int ReminderCount { get; set; }
    public DateTimeOffset? LastReminderAt { get; set; }
    public string? AiAnalysisJson { get; set; }
}

public sealed class Finding : Entity, IOrgScoped
{
    public DateTimeOffset? ReputationCheckDueAt { get; set; }
    public Guid? WorkspaceId { get; set; }
    public Guid OrganizationId { get; set; }
    public required string RuleCode { get; set; }
    public Guid? TenantId { get; set; }
    public Guid ServerId { get; set; }
    public Severity Severity { get; set; }
    public required string Title { get; set; }
    public string Summary { get; set; } = "";
    public Dictionary<string, string> Evidence { get; set; } = [];
    public DateTimeOffset FirstSeen { get; set; }
    public DateTimeOffset LastSeen { get; set; }
    public Guid? IncidentId { get; set; }
}

public enum ActionMode { Auto, Approval }

public enum ActionStatus { PendingApproval, Queued, Sent, Succeeded, Failed, Rejected, Expired, Reverted }

public sealed class KellaAction : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public Guid? IncidentId { get; set; }
    public Guid ServerId { get; set; }
    /// <summary>One of <see cref="Kella.Core.Actions.ActionKinds"/>.</summary>
    public required string Kind { get; set; }
    public Dictionary<string, string> Params { get; set; } = [];
    public ActionMode Mode { get; set; }
    public ActionStatus Status { get; set; }
    public string? Label { get; set; }
    public string RequestedBy { get; set; } = "system";
    public string? ApprovedBy { get; set; }
    public DateTimeOffset? ExpiresAt { get; set; }
    public DateTimeOffset? ExecutedAt { get; set; }
    public string? ResultJson { get; set; }
}

public sealed class AgentCommand : Entity
{
    public Guid ServerId { get; set; }
    public Guid ActionId { get; set; }
    /// <summary>JSON payload (SPEC §6): kind, params and expiresAt. Signed as a whole in Phase 1.</summary>
    public string Payload { get; set; } = "{}";
    public string Signature { get; set; } = "";
    public string Status { get; set; } = "queued";
    public DateTimeOffset? FetchedAt { get; set; }
    public DateTimeOffset? EnforcementDeliveredAt { get; set; }
    public DateTimeOffset? AckedAt { get; set; }
}

public sealed class Rule : Entity
{
    /// <summary>Null for built-in rules; set when an organization overrides one.</summary>
    public Guid? OrganizationId { get; set; }
    public required string Code { get; set; }
    public bool Enabled { get; set; } = true;
    public Dictionary<string, string> Params { get; set; } = [];
}

public sealed class AlertRoute : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public Severity Severity { get; set; }
    /// <summary>One or more of email, telegram, whatsapp, voice, dashboard.</summary>
    public List<string> Channels { get; set; } = [];
}

public sealed class AlertDelivery : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public Guid IncidentId { get; set; }
    public required string Channel { get; set; }
    public required string Recipient { get; set; }
    public string Status { get; set; } = "pending";
    public DateTimeOffset? SentAt { get; set; }
    public string? Reply { get; set; }
    public long? MessageId { get; set; }
    /// <summary>Telegram chat the message id belongs to; message ids are only unique per chat.</summary>
    public string? ChatId { get; set; }
    public Severity? Severity { get; set; }
    public List<Guid> ActionIds { get; set; } = [];
    public Guid? UserId { get; set; }
    public string? DeliveryKey { get; set; }
    public string? PayloadJson { get; set; }
    public string? ProviderId { get; set; }
    public string? Destination { get; set; }
    public int Attempts { get; set; }
    public DateTimeOffset? NextAttemptAt { get; set; }
    public bool IsEscalation { get; set; }
    public string? ProviderOutcome { get; set; }
}

public sealed class NotificationReply : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public required string Provider { get; set; }
    public required string EventKey { get; set; }
}

/// <summary>Rolling hourly percentiles per entity (SPEC §9).</summary>
public sealed class Baseline : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public required string EntityKind { get; set; }
    public required string EntityId { get; set; }
    /// <summary>0 = Monday 00:00 … 167 = Sunday 23:00, in UTC.</summary>
    public int HourOfWeek { get; set; }
    public double P50 { get; set; }
    public double P95 { get; set; }
}

public sealed class AuditEntry : IOrgScoped
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public Guid OrganizationId { get; set; }
    public required string ActorType { get; set; }
    public required string ActorId { get; set; }
    public required string Verb { get; set; }
    public required string Target { get; set; }
    public string? DataJson { get; set; }
    public DateTimeOffset Ts { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class TelegramUpdate
{
    public long UpdateId { get; set; }
    public DateTimeOffset ProcessedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// One DNSBL source's verdict for a sending IP. A new row starts when the verdict changes,
/// so the rows are the source's history and the latest row is its current status.
/// </summary>
public sealed class IpReputationCheck : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public Guid ServerId { get; set; }
    public required string Ip { get; set; }
    public required string Source { get; set; }
    /// <summary>listed, not-listed, refused, error or not-configured.</summary>
    public required string Status { get; set; }
    public string? ReturnCode { get; set; }
    public DateTimeOffset FirstSeenAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
}

public sealed class IpReputation : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public Guid ServerId { get; set; }
    public required string Ip { get; set; }
    public bool Listed { get; set; }
    public string? ReturnCode { get; set; }
    /// <summary>The single DNSBL incident opened for the current listing; cleared on delisting.</summary>
    public Guid? IncidentId { get; set; }
    public DateTimeOffset? ListedSince { get; set; }
    public DateTimeOffset LastChecked { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>A Risk Map node. Natural key is unique per organization and type.</summary>
public sealed class GraphNode : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public required string Type { get; set; }
    public required string Key { get; set; }
    /// <summary>"inventory" for nodes rebuilt from tables, "events" for nodes learned from telemetry.</summary>
    public required string Origin { get; set; }
    public Guid? TenantId { get; set; }
    public Guid? WorkspaceId { get; set; }
    public Dictionary<string, string> Properties { get; set; } = [];
    public DateTimeOffset FirstSeen { get; set; }
    public DateTimeOffset LastSeen { get; set; }
    /// <summary>Set when the underlying asset is disabled or deleted; the node stays for incident history.</summary>
    public DateTimeOffset? RemovedAt { get; set; }
}

/// <summary>A Risk Map relationship with aggregates instead of one row per event.</summary>
public sealed class GraphEdge : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public required string Type { get; set; }
    public Guid FromId { get; set; }
    public Guid ToId { get; set; }
    public required string Origin { get; set; }
    public Guid? TenantId { get; set; }
    public Guid? WorkspaceId { get; set; }
    public long Count { get; set; } = 1;
    public DateTimeOffset FirstSeen { get; set; }
    public DateTimeOffset LastSeen { get; set; }
    public Dictionary<string, string> Properties { get; set; } = [];
}

/// <summary>Per-organization graph bookkeeping: backfill, reconciliation and limits.</summary>
public sealed class GraphState : IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public DateTimeOffset? BackfilledAt { get; set; }
    public DateTimeOffset? ReconciledAt { get; set; }
    public int NodeCount { get; set; }
    public int EdgeCount { get; set; }
    public string? LimitReached { get; set; }
    public DateTimeOffset? LimitReachedAt { get; set; }
}

/// <summary>A materialized graph analysis result (exposure, shared resources, risk scores, campaigns).</summary>
public sealed class GraphRollup : IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public required string Kind { get; set; }
    public required string Json { get; set; }
    public DateTimeOffset ComputedAt { get; set; }
    public int DurationMs { get; set; }
}

/// <summary>
/// Lite edition plan limits for one organization (lite/KELLA-LITE-APPSUMO.md §5.3).
/// Absent in Full edition, where nothing is limited by plan.
/// </summary>
public sealed class PlanLimits : IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public string Edition { get; set; } = "lite";
    public int Tier { get; set; } = 1;
    public int Servers { get; set; } = 3;
    public int Monitors { get; set; } = 10;
    public int MonitorIntervalSec { get; set; } = 300;
    public int RetentionDays { get; set; } = 14;
    public int Members { get; set; } = 1;
    public bool WebGuard { get; set; }
    public bool WhiteLabel { get; set; }
    /// <summary>Where the plan came from: appsumo | direct.</summary>
    public string Source { get; set; } = "direct";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public enum MonitorKind { Http, Tcp, Heartbeat }
public enum MonitorStatus { Unknown, Up, Down }

/// <summary>
/// An uptime / TCP / cron-heartbeat monitor checked from the central worker
/// (Lite step L4). Heartbeat monitors are pinged by the customer's job; the
/// ping token itself is never stored, only its SHA-256 hash.
/// </summary>
public sealed class UptimeMonitor : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public required string Name { get; set; }
    public MonitorKind Kind { get; set; } = MonitorKind.Http;
    /// <summary>HTTP(S) URL for Http monitors; host name or IP for Tcp monitors.</summary>
    public string Target { get; set; } = "";
    public int? Port { get; set; }
    public int IntervalSec { get; set; } = 300;
    /// <summary>Heartbeat only: extra seconds allowed after the expected interval.</summary>
    public int GraceSec { get; set; } = 300;
    public bool Enabled { get; set; } = true;
    public bool ShowOnStatusPage { get; set; } = true;
    /// <summary>Optional keyword check for HTTP monitors (Phase E).</summary>
    public string? Keyword { get; set; }
    public bool KeywordMustContain { get; set; } = true;
    /// <summary>Fail the check when slower than this (Phase E).</summary>
    public int? ResponseTimeThresholdMs { get; set; }
    /// <summary>Maintenance window: while in the future, checks record but never alert.</summary>
    public DateTimeOffset? PausedUntil { get; set; }
    public MonitorStatus Status { get; set; } = MonitorStatus.Unknown;
    public int ConsecutiveFailures { get; set; }
    public DateTimeOffset? LastCheckedAt { get; set; }
    public DateTimeOffset? LastSuccessAt { get; set; }
    public DateTimeOffset? LastFailureAt { get; set; }
    public DateTimeOffset? LastPingAt { get; set; }
    public int? LastLatencyMs { get; set; }
    public int? LastStatusCode { get; set; }
    public string? LastError { get; set; }
    public string? PingTokenHash { get; set; }
    /// <summary>The single open down incident for this monitor; cleared on recovery.</summary>
    public Guid? IncidentId { get; set; }
    // Expiry tracking (Lite step L5), filled by the daily expiry check.
    public DateTimeOffset? SslExpiresAt { get; set; }
    public DateTimeOffset? DomainExpiresAt { get; set; }
    public DateTimeOffset? ExpiryCheckedAt { get; set; }
    /// <summary>Comma list of thresholds already alerted, e.g. "30,7". Reset when the expiry date moves.</summary>
    public string SslAlertsSent { get; set; } = "";
    public string DomainAlertsSent { get; set; } = "";
}

/// <summary>One monitor check result; the rows are the history graph.</summary>
public sealed class MonitorCheck : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public Guid MonitorId { get; set; }
    public DateTimeOffset Ts { get; set; } = DateTimeOffset.UtcNow;
    public bool Ok { get; set; }
    public int? LatencyMs { get; set; }
    public int? StatusCode { get; set; }
    public string? Error { get; set; }
}

/// <summary>Public status page settings for one organization (Lite step L4).</summary>
public sealed class StatusPage : IOrgScoped
{
    public Guid OrganizationId { get; set; }
    public required string Slug { get; set; }
    public string Title { get; set; } = "Status";
    public bool Enabled { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// An AppSumo lifetime-deal license (Lite step L6). Not org-scoped: a license
/// exists before any organization is attached (purchase precedes signup), so
/// the webhook resolves it by license key alone, like a credential lookup.
/// </summary>
public sealed class AppSumoLicense
{
    public Guid LicenseKey { get; set; }
    public Guid? OrganizationId { get; set; }
    public int Tier { get; set; } = 1;
    /// <summary>inactive | active | deactivated (refunded; 7-day read-only grace).</summary>
    public string Status { get; set; } = "inactive";
    public Guid? PrevLicenseKey { get; set; }
    public Guid? ParentLicenseKey { get; set; }
    public int UnitQuantity { get; set; } = 1;
    public DateTimeOffset? ActivatedAt { get; set; }
    public DateTimeOffset? DeactivatedAt { get; set; }
    public string? LastEvent { get; set; }
    public DateTimeOffset? LastEventAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Every AppSumo webhook received, for support and idempotency (Lite step L6).</summary>
public sealed class AppSumoEvent
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public Guid LicenseKey { get; set; }
    public required string Event { get; set; }
    public DateTimeOffset EventTimestamp { get; set; }
    /// <summary>The payload's created_at; stable across retries, part of the idempotency key.</summary>
    public DateTimeOffset CreatedAt { get; set; }
    public required string PayloadJson { get; set; }
    public DateTimeOffset ReceivedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>An organization webhook alert destination: Slack, Discord or a generic signed webhook (Lite step L8).</summary>
public sealed class OrgAlertChannel : Entity, IOrgScoped
{
    public Guid OrganizationId { get; set; }
    /// <summary>slack | discord | webhook</summary>
    public required string Kind { get; set; }
    public string Name { get; set; } = "";
    public required string Url { get; set; }
    /// <summary>Generic webhook only: HMAC signing secret. Never returned by the API.</summary>
    public string? Secret { get; set; }
    public bool Enabled { get; set; } = true;
}
