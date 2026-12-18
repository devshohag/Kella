using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Kella.Core;
using Kella.Core.Ai;
using Kella.Core.Domain;

namespace Kella.Infrastructure.Data;

/// <summary>
/// Every <see cref="IOrgScoped"/> entity is filtered to the current organization.
/// Rows are invisible when no organization is set (e.g. anonymous requests).
/// </summary>
public sealed class KellaDbContext(DbContextOptions<KellaDbContext> options, IOrgContext org) : DbContext(options)
{
    private Guid? CurrentOrgId => org.OrganizationId;

    public DbSet<Organization> Organizations => Set<Organization>();
    public DbSet<User> Users => Set<User>();
    public DbSet<AuthSession> AuthSessions => Set<AuthSession>();
    public DbSet<Server> Servers => Set<Server>();
    public DbSet<EnrollmentKey> EnrollmentKeys => Set<EnrollmentKey>();
    public DbSet<Tenant> Tenants => Set<Tenant>();
    public DbSet<Asset> Assets => Set<Asset>();
    public DbSet<Workspace> Workspaces => Set<Workspace>();
    public DbSet<KellaEvent> Events => Set<KellaEvent>();
    public DbSet<EventReceipt> EventReceipts => Set<EventReceipt>();
    public DbSet<Finding> Findings => Set<Finding>();
    public DbSet<Incident> Incidents => Set<Incident>();
    public DbSet<IncidentAnalysisJob> IncidentAnalysisJobs => Set<IncidentAnalysisJob>();
    public DbSet<ReportSummaryDelivery> ReportSummaryDeliveries => Set<ReportSummaryDelivery>();
    public DbSet<KellaAction> Actions => Set<KellaAction>();
    public DbSet<AgentCommand> AgentCommands => Set<AgentCommand>();
    public DbSet<Rule> Rules => Set<Rule>();
    public DbSet<AlertRoute> AlertRoutes => Set<AlertRoute>();
    public DbSet<AlertDelivery> AlertDeliveries => Set<AlertDelivery>();
    public DbSet<NotificationReply> NotificationReplies => Set<NotificationReply>();
    public DbSet<Baseline> Baselines => Set<Baseline>();
    public DbSet<AuditEntry> AuditLog => Set<AuditEntry>();
    public DbSet<TelegramUpdate> TelegramUpdates => Set<TelegramUpdate>();
    public DbSet<IpReputation> IpReputations => Set<IpReputation>();
    public DbSet<IpReputationCheck> IpReputationChecks => Set<IpReputationCheck>();
    public DbSet<GraphNode> GraphNodes => Set<GraphNode>();
    public DbSet<GraphEdge> GraphEdges => Set<GraphEdge>();
    public DbSet<GraphState> GraphStates => Set<GraphState>();
    public DbSet<GraphRollup> GraphRollups => Set<GraphRollup>();
    public DbSet<MailboxCountry> MailboxCountries => Set<MailboxCountry>();
    public DbSet<PlanLimits> PlanLimits => Set<PlanLimits>();
    public DbSet<UptimeMonitor> Monitors => Set<UptimeMonitor>();
    public DbSet<MonitorCheck> MonitorChecks => Set<MonitorCheck>();
    public DbSet<StatusPage> StatusPages => Set<StatusPage>();
    public DbSet<AppSumoLicense> AppSumoLicenses => Set<AppSumoLicense>();
    public DbSet<AppSumoEvent> AppSumoEvents => Set<AppSumoEvent>();
    public DbSet<OrgAlertChannel> OrgAlertChannels => Set<OrgAlertChannel>();

    public Task<bool> IsOrganizationActiveAsync(Guid id, CancellationToken ct) =>
        Organizations.AnyAsync(o => o.Id == id && o.DisabledAt == null, ct);

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<Organization>().ToTable("organizations");
        b.Entity<Organization>().Property(x => x.DisabledAt).IsConcurrencyToken();
        b.Entity<Organization>().Property(x => x.Settings).HasJsonConversion().HasColumnType("jsonb").IsConcurrencyToken();

        b.Entity<User>().ToTable("users").HasIndex(x => x.Email).IsUnique();
        b.Entity<User>().HasOne<Workspace>().WithMany()
            .HasForeignKey(x => new { x.OrganizationId, x.WorkspaceAccessId })
            .HasPrincipalKey(x => new { x.OrganizationId, x.Id }).OnDelete(DeleteBehavior.Restrict);
        b.Entity<User>().HasOne<Tenant>().WithMany()
            .HasForeignKey(x => new { x.OrganizationId, x.TenantAccessId })
            .HasPrincipalKey(x => new { x.OrganizationId, x.Id }).OnDelete(DeleteBehavior.Restrict);
        var sessions = b.Entity<AuthSession>().ToTable("auth_sessions");
        sessions.Property(x => x.RefreshNonce).IsConcurrencyToken();
        sessions.Property(x => x.RevokedAt).IsConcurrencyToken();
        sessions.HasOne<User>().WithMany()
            .HasForeignKey(x => new { x.OrganizationId, x.UserId })
            .HasPrincipalKey(x => new { x.OrganizationId, x.Id }).OnDelete(DeleteBehavior.Cascade);

        b.Entity<Server>().ToTable("servers").HasIndex(x => x.KeyHash);
        b.Entity<Server>().Property(x => x.KeyHash).IsConcurrencyToken();
        b.Entity<Server>().Property(x => x.Status).IsConcurrencyToken();
        b.Entity<Server>().Property(x => x.LastHeartbeatAt).IsConcurrencyToken();
        b.Entity<Server>().Property(x => x.LastSeenAt).IsConcurrencyToken();
        b.Entity<Server>().PrimitiveCollection(x => x.Detected).HasColumnType("jsonb");
        b.Entity<Server>().PrimitiveCollection(x => x.Guards).HasColumnType("text[]");
        b.Entity<Server>().Property(x => x.Capabilities).HasJsonConversion().HasColumnType("jsonb");
        b.Entity<Server>().PrimitiveCollection(x => x.FailedServices).HasColumnType("jsonb");
        b.Entity<Server>().Property(x => x.ContainersJson).HasColumnType("jsonb");
        b.Entity<Server>().Property(x => x.SoftwareJson).HasColumnType("jsonb");
        b.Entity<Server>().Property(x => x.CveExposuresJson).HasColumnType("jsonb");

        b.Entity<EnrollmentKey>().ToTable("enrollment_keys").HasIndex(x => x.KeyHash).IsUnique();

        b.Entity<Tenant>().ToTable("tenants");

        b.Entity<Asset>().ToTable("assets").HasIndex(x => new { x.OrganizationId, x.Kind, x.Identifier }).IsUnique();
        b.Entity<Asset>().Property(x => x.Meta).HasJsonConversion().HasColumnType("jsonb");
        b.Entity<Workspace>().ToTable("workspaces");
        b.Entity<Workspace>().HasIndex(x => new { x.OrganizationId, x.Name }).IsUnique();
        b.Entity<Asset>().HasOne<Workspace>().WithMany()
            .HasForeignKey(x => new { x.OrganizationId, x.WorkspaceId })
            .HasPrincipalKey(x => new { x.OrganizationId, x.Id }).OnDelete(DeleteBehavior.Restrict);
        b.Entity<Asset>().HasOne<Tenant>().WithMany()
            .HasForeignKey(x => new { x.OrganizationId, x.TenantId })
            .HasPrincipalKey(x => new { x.OrganizationId, x.Id }).OnDelete(DeleteBehavior.Restrict);
        b.Entity<Asset>().HasOne<Server>().WithMany()
            .HasForeignKey(x => new { x.OrganizationId, x.ServerId })
            .HasPrincipalKey(x => new { x.OrganizationId, x.Id }).OnDelete(DeleteBehavior.Restrict);

        // events is range-partitioned by ts in the migration; a partitioned table's primary key must contain it.
        b.Entity<KellaEvent>().ToTable("events").HasKey(x => new { x.Id, x.Ts });
        b.Entity<EventReceipt>().ToTable("event_receipts").HasKey(x => new { x.OrganizationId, x.Id });
        b.Entity<EventReceipt>().HasIndex(x => new { x.OrganizationId, x.PublishedAt, x.ReceivedAt });
        b.Entity<EventReceipt>().HasIndex(x => new { x.OrganizationId, x.MetricsExportedAt, x.EventTs });
        b.Entity<KellaEvent>().HasIndex(x => new { x.OrganizationId, x.Ts });
        b.Entity<KellaEvent>().Property(x => x.Attrs).HasJsonConversion().HasColumnType("jsonb");

        b.Entity<Finding>().ToTable("findings");
        b.Entity<Finding>().Property(x => x.Evidence).HasJsonConversion().HasColumnType("jsonb");
        b.Entity<Finding>().HasIndex(x => new { x.OrganizationId, x.ReputationCheckDueAt });

        b.Entity<Incident>().ToTable("incidents").HasIndex(x => new { x.OrganizationId, x.Number }).IsUnique();
        b.Entity<Incident>().Property(x => x.AiAnalysisJson).HasColumnType("jsonb");
        var analysis = b.Entity<IncidentAnalysisJob>().ToTable("incident_analysis_jobs");
        analysis.HasIndex(x => new { x.OrganizationId, x.IncidentId }).IsUnique();
        analysis.HasIndex(x => new { x.OrganizationId, x.Status, x.DueAt });
        analysis.Property(x => x.Status).HasConversion<string>();
        analysis.Property(x => x.UpdatedAt).IsConcurrencyToken();
        analysis.Property(x => x.AnalysisJson).HasColumnType("jsonb");
        var summaries = b.Entity<ReportSummaryDelivery>().ToTable("report_summary_deliveries");
        summaries.HasIndex(x => new { x.OrganizationId, x.PeriodKey, x.RecipientId }).IsUnique();
        summaries.HasIndex(x => new { x.OrganizationId, x.Status, x.NextAttemptAt });
        summaries.Property(x => x.UpdatedAt).IsConcurrencyToken();
        b.Entity<Incident>().Property(x => x.UpdatedAt).IsConcurrencyToken();
        b.Entity<Incident>().Property(x => x.Status).IsConcurrencyToken();

        b.Entity<KellaAction>().ToTable("actions");
        b.Entity<KellaAction>().Property(x => x.Status).IsConcurrencyToken();
        b.Entity<KellaAction>().Property(x => x.Params).HasJsonConversion().HasColumnType("jsonb");
        b.Entity<KellaAction>().Property(x => x.ResultJson).HasColumnType("jsonb");

        b.Entity<AgentCommand>().ToTable("agent_commands").HasIndex(x => new { x.ServerId, x.Status });
        b.Entity<AgentCommand>().Property(x => x.Payload).HasColumnType("jsonb");
        b.Entity<AgentCommand>().Property(x => x.AckedAt).IsConcurrencyToken();
        b.Entity<AgentCommand>().HasIndex(x => x.EnforcementDeliveredAt);

        b.Entity<Rule>().ToTable("rules").HasIndex(x => new { x.OrganizationId, x.Code }).IsUnique();
        b.Entity<Rule>().Property(x => x.Params).HasJsonConversion().HasColumnType("jsonb");
        // Built-in rules have no organization and are visible to everyone.
        b.Entity<Rule>().HasQueryFilter(r => r.OrganizationId == null || r.OrganizationId == CurrentOrgId);

        b.Entity<AlertRoute>().ToTable("alert_routes").HasIndex(x => new { x.OrganizationId, x.Severity }).IsUnique();
        b.Entity<AlertRoute>().PrimitiveCollection(x => x.Channels).HasColumnType("text[]");

        b.Entity<AlertDelivery>().ToTable("alert_deliveries").HasIndex(x => new { x.OrganizationId, x.IncidentId });
        b.Entity<AlertDelivery>().ToTable("alert_deliveries").HasIndex(x => new { x.OrganizationId, x.ChatId, x.MessageId });
        b.Entity<AlertDelivery>().PrimitiveCollection(x => x.ActionIds).HasColumnType("uuid[]");
        b.Entity<AlertDelivery>().Property(x => x.UpdatedAt).IsConcurrencyToken();
        b.Entity<AlertDelivery>().Property(x => x.PayloadJson).HasColumnType("jsonb");
        b.Entity<AlertDelivery>().HasIndex(x => new { x.OrganizationId, x.DeliveryKey }).IsUnique();
        b.Entity<AlertDelivery>().HasIndex(x => new { x.OrganizationId, x.Status, x.NextAttemptAt });
        b.Entity<AlertDelivery>().HasIndex(x => new { x.OrganizationId, x.Channel, x.ProviderId });
        b.Entity<NotificationReply>().ToTable("notification_replies").HasIndex(x => new { x.OrganizationId, x.Provider, x.EventKey }).IsUnique();

        b.Entity<Baseline>().ToTable("baselines").HasIndex(x => new { x.OrganizationId, x.EntityKind, x.EntityId, x.HourOfWeek }).IsUnique();

        b.Entity<AuditEntry>().ToTable("audit_log").HasIndex(x => new { x.OrganizationId, x.Ts });
        b.Entity<AuditEntry>().Property(x => x.DataJson).HasColumnType("jsonb");

        b.Entity<TelegramUpdate>().ToTable("telegram_updates").HasKey(x => x.UpdateId);
        b.Entity<TelegramUpdate>().Property(x => x.UpdateId).ValueGeneratedNever();

        b.Entity<IpReputation>().ToTable("ip_reputation").HasIndex(x => new { x.OrganizationId, x.Ip }).IsUnique();
        b.Entity<IpReputationCheck>().ToTable("ip_reputation_checks").HasIndex(x => new { x.OrganizationId, x.Ip, x.Source, x.LastSeenAt });
        b.Entity<GraphNode>(e =>
        {
            e.ToTable("graph_nodes", "graph");
            e.Property(x => x.Properties).HasJsonConversion().HasColumnType("jsonb");
            e.HasIndex(x => new { x.OrganizationId, x.Type, x.Key }).IsUnique();
            e.HasIndex(x => new { x.OrganizationId, x.Type, x.LastSeen });
        });
        b.Entity<GraphEdge>(e =>
        {
            e.ToTable("graph_edges", "graph");
            e.Property(x => x.Properties).HasJsonConversion().HasColumnType("jsonb");
            e.HasIndex(x => new { x.OrganizationId, x.Type, x.FromId, x.ToId }).IsUnique();
            e.HasIndex(x => new { x.OrganizationId, x.FromId });
            e.HasIndex(x => new { x.OrganizationId, x.ToId });
        });
        b.Entity<GraphState>(e => { e.ToTable("graph_state", "graph"); e.HasKey(x => x.OrganizationId); });
        b.Entity<GraphRollup>(e => { e.ToTable("graph_rollups", "graph"); e.HasKey(x => new { x.OrganizationId, x.Kind }); });
        b.Entity<MailboxCountry>().ToTable("mailbox_countries")
            .HasKey(x => new { x.OrganizationId, x.ServerId, x.Scope, x.Mailbox, x.Country });
        b.Entity<MailboxCountry>().HasIndex(x => new { x.OrganizationId, x.LastSeenAt });
        b.Entity<PlanLimits>().ToTable("plan_limits").HasKey(x => x.OrganizationId);
        b.Entity<UptimeMonitor>().ToTable("monitors").HasIndex(x => new { x.OrganizationId, x.Enabled });
        b.Entity<UptimeMonitor>().HasIndex(x => x.PingTokenHash).IsUnique();
        b.Entity<MonitorCheck>().ToTable("monitor_checks").HasIndex(x => new { x.OrganizationId, x.MonitorId, x.Ts });
        b.Entity<StatusPage>().ToTable("status_pages").HasKey(x => x.OrganizationId);
        b.Entity<StatusPage>().HasIndex(x => x.Slug).IsUnique();
        b.Entity<AppSumoLicense>().ToTable("appsumo_licenses").HasKey(x => x.LicenseKey);
        b.Entity<AppSumoLicense>().HasIndex(x => x.OrganizationId);
        var appsumoEvents = b.Entity<AppSumoEvent>().ToTable("appsumo_events");
        appsumoEvents.HasIndex(x => new { x.LicenseKey, x.Event, x.CreatedAt }).IsUnique();
        appsumoEvents.Property(x => x.PayloadJson).HasColumnType("jsonb");
        b.Entity<OrgAlertChannel>().ToTable("org_alert_channels")
            .HasIndex(x => new { x.OrganizationId, x.Kind, x.Enabled });

        foreach (var type in b.Model.GetEntityTypes().Where(t => typeof(IOrgScoped).IsAssignableFrom(t.ClrType)))
        {
            var method = typeof(KellaDbContext).GetMethod(nameof(ApplyOrgFilter),
                System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!;
            method.MakeGenericMethod(type.ClrType).Invoke(this, [b]);
        }
    }

    private void ApplyOrgFilter<T>(ModelBuilder b) where T : class, IOrgScoped
    {
        Expression<Func<T, bool>> filter = e => CurrentOrgId != null && e.OrganizationId == CurrentOrgId;
        b.Entity<T>().HasQueryFilter(filter);
    }
}
