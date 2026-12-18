using Kella.Infrastructure.Graph;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Kella.Core;
using Kella.Core.Rules;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Kella.Infrastructure.Security;

namespace Kella.Infrastructure;

public static class DependencyInjection
{
    /// <summary>Database, org context, event bus and built-in rules.</summary>
    public static IServiceCollection AddKellaInfrastructure(this IServiceCollection services, IConfiguration config)
    {
        services.AddScoped<OrgContext>();
        services.AddScoped<IOrgContext>(sp => sp.GetRequiredService<OrgContext>());
        services.AddScoped<Ai.IncidentContextBuilder>();
        services.AddScoped<PlanLimitService>();
        services.AddSingleton(new Licensing.AppSumoOptions(config));
        services.AddScoped<Licensing.AppSumoLicenseService>();
        services.AddSingleton<Licensing.IAppSumoOAuthClient>(sp => new Licensing.AppSumoOAuthClient(
            sp.GetRequiredService<Licensing.AppSumoOptions>(),
            new HttpClientHandler { AllowAutoRedirect = false }));
        services.AddSingleton<Monitoring.MonitorService>();
        services.AddSingleton<Monitoring.ExpiryService>();
        services.AddSingleton<Monitoring.CveWatchService>();
        services.AddSingleton<IpReputationService>();

        var cs = config.GetConnectionString("Postgres");
        // Unique name per host: EF's in-memory store is process-wide, so a fixed name would leak rows
        // between test hosts (and between parallel test classes).
        var inMemoryName = $"kella-{Guid.NewGuid():N}";
        var enforceIsolation = config.GetValue<bool>("Kella:Database:UseRestrictedRole");
        if (enforceIsolation && (string.IsNullOrWhiteSpace(cs) || new Npgsql.NpgsqlConnectionStringBuilder(cs).NoResetOnClose))
            throw new InvalidOperationException("Restricted database access requires PostgreSQL with connection reset enabled.");
        services.AddDbContext<KellaDbContext>((sp, o) =>
        {
            if (string.IsNullOrWhiteSpace(cs)) o.UseInMemoryDatabase(inMemoryName);
            else o.UseNpgsql(cs);
            if (enforceIsolation)
                o.AddInterceptors(new OrganizationConnectionInterceptor(sp.GetRequiredService<IOrgContext>()));
        });

        var natsUrl = config["Nats:Url"];
        if (!string.IsNullOrWhiteSpace(natsUrl) && string.IsNullOrWhiteSpace(cs))
            throw new InvalidOperationException("A shared Postgres connection is required when Nats:Url is configured.");
        if (string.IsNullOrWhiteSpace(natsUrl)) services.AddSingleton<IEventBus, InProcessEventBus>();
        else services.AddSingleton<IEventBus>(_ => new NatsEventBus(natsUrl,
            TimeSpan.FromSeconds(Math.Clamp(config.GetValue("Nats:AckWaitSeconds", 300), 1, 300))));
        services.AddSingleton<CommandSigner>();
        services.AddSingleton<IDnsResolver, SystemDnsResolver>();
        services.AddSingleton(_ => new CloudflareSiteWaf(new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })));
        services.AddSingleton<DbBaselineProvider>();
        services.AddSingleton<IBaselineProvider>(sp => sp.GetRequiredService<DbBaselineProvider>());
        services.AddScoped<IAlertRouter, Alerting.AlertRouter>();
        services.AddSingleton(sp => Alerting.AlertSettings.Telegram(sp.GetRequiredService<IConfiguration>()));
        services.AddSingleton<Alerting.TelegramAlertChannel>();
        services.AddSingleton<IAlertChannel>(sp => sp.GetRequiredService<Alerting.TelegramAlertChannel>());
        services.AddSingleton(new Alerting.NotificationOptions(config));
        services.AddSingleton(_ => new Alerting.NotificationHttpClient(new HttpClient(
            new SocketsHttpHandler { AllowAutoRedirect = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) })
            { Timeout = TimeSpan.FromSeconds(15) }));
        services.AddSingleton<Alerting.SmtpNotification>();
        services.AddSingleton<IAlertChannel>(sp => sp.GetRequiredService<Alerting.SmtpNotification>());
        services.AddSingleton<Alerting.WhatsAppNotification>();
        services.AddSingleton<IAlertChannel>(sp => sp.GetRequiredService<Alerting.WhatsAppNotification>());
        services.AddSingleton<IAlertChannel>(sp =>
            config["Kella:Voice:Provider"]?.Trim().ToLowerInvariant() switch
            {
                "meghly" => new Alerting.MeghlyVoiceNotification(sp.GetRequiredService<Alerting.NotificationOptions>(), sp.GetRequiredService<Alerting.NotificationHttpClient>()),
                null or "" or "twilio" => new Alerting.TwilioNotification(sp.GetRequiredService<Alerting.NotificationOptions>(), sp.GetRequiredService<Alerting.NotificationHttpClient>()),
                _ => throw new InvalidOperationException("Unsupported Kella voice provider. Use meghly or twilio."),
            });
        services.AddScoped<Alerting.AlertDispatcher>();
        services.AddSingleton<Alerting.WebhookAlertChannel>();

        // Built-in rules (SPEC §9). Add new rules here.
        var holdTtlSeconds = config.GetValue("Kella:Mail:HoldTtlSeconds", MailDefaults.HoldTtlSeconds);
        services.AddSingleton<IRule, SshBruteForceRule>();
        services.AddSingleton<IRule, WindowsRdpRule>();
        services.AddSingleton<IRule, WindowsActivityRule>();
        services.AddSingleton<IRule, WindowsDefenderRule>();
        services.AddSingleton<IRule, DatabaseRule>();
        services.AddSingleton<IRule, InfrastructureRule>();
        services.AddSingleton<IRule, ServiceAvailabilityRule>();
        services.AddSingleton<IRule, ServiceFailedRule>();
        services.AddSingleton<IRule, ContainerDownRule>();
        services.AddSingleton<IRule, MailBruteForceIpRule>();
        services.AddSingleton<IRule, MailBruteForceAccountRule>();
        services.AddSingleton<IRule, MailFilterHealthRule>();
        services.AddSingleton<IRule>(new MailFilterVolumeRule(
            Math.Clamp(config.GetValue("Kella:Mail:FilterVolumeThreshold", 100), 10, 10000)));
        services.AddSingleton<IRule, MailNewCountryLoginRule>();
        services.AddSingleton<IRule>(new MailQueueGrowthRule(
            Math.Clamp(config.GetValue("Kella:Mail:QueueDeferredThreshold", 5000), 1, 10_000_000),
            Math.Clamp(config.GetValue("Kella:Mail:QueueGrowthFactor", 4d), 1.5, 100),
            Math.Clamp(config.GetValue("Kella:Mail:QueueGrowthFloor", 100), 1, 1_000_000)));
        services.AddSingleton<IRule, WebMalwareRule>();
        services.AddSingleton<IRule>(new SipBruteForceRule(
            Math.Clamp(config.GetValue("Kella:Voice:SipFailureThreshold", 20), 1, 4096),
            Math.Clamp(config.GetValue("Kella:Voice:SipWindowMinutes", 5), 1, 60)));
        services.AddSingleton<IRule, TollFraudRule>();
        services.AddSingleton<IRule>(new WebTrafficRule(
            Math.Clamp(config.GetValue("Kella:Web:MinimumRpm", 300), 1, 1_000_000),
            config.GetValue("Kella:Web:SpikeMultiplier", 5d) is >= 2 and <= 20 and var multiplier ? multiplier : 5d));
        services.AddSingleton<IMailLoginCountrySource>(_ => new MailLoginCountrySource(config["Kella:Mail:CountryNetworksFile"]));
        services.AddSingleton<IRule>(sp => new MailOutboundSpikeRule(
            baselines: sp.GetRequiredService<IBaselineProvider>(), holdTtlSeconds: holdTtlSeconds));
        services.AddSingleton<IRule>(sp => new MailAccountTakeoverRule(holdTtlSeconds: holdTtlSeconds));
        services.AddSingleton<IRule>(new MailLocalSubmissionSpikeRule(
            Math.Clamp(config.GetValue("Kella:Mail:LocalSubmissionThreshold", 100), 1, 1_000_000)));
        services.AddSingleton<IRule>(new HostUsageRule("server.cpu_high", "CPU", metrics => metrics.CpuPct,
            Math.Clamp(config.GetValue("Kella:HostMetrics:CpuThresholdPct", 90d), 1, 100)));
        services.AddSingleton<IRule>(new HostUsageRule("server.mem_high", "memory", metrics => metrics.MemPct,
            Math.Clamp(config.GetValue("Kella:HostMetrics:MemoryThresholdPct", 90d), 1, 100)));
        services.AddSingleton<IRule>(new HostUsageRule("server.disk_high", "disk", metrics => metrics.DiskPct,
            Math.Clamp(config.GetValue("Kella:HostMetrics:DiskThresholdPct", 85d), 1, 100)));

        var graphOptions = new GraphOptions(
            Math.Clamp(config.GetValue("Kella:Graph:MaxNodes", 100_000), 100, 10_000_000),
            Math.Clamp(config.GetValue("Kella:Graph:MaxEdges", 500_000), 100, 50_000_000),
            Math.Clamp(config.GetValue("Kella:Graph:MaxAttackers", 10_000), 10, 1_000_000),
            Math.Clamp(config.GetValue("Kella:Graph:AttackerTtlDays", 30), 1, 365),
            Math.Clamp(config.GetValue("Kella:Graph:LoginTtlDays", 90), 1, 730),
            config.GetValue("Kella:Graph:EnabledByDefault", false));
        services.AddSingleton(graphOptions);
        services.AddSingleton<GraphEventProjector>();
        services.AddSingleton<GraphBudget>();
        services.AddSingleton<Kella.Infrastructure.Graph.Aws.IAwsInventorySource, Kella.Infrastructure.Graph.Aws.AwsSdkInventorySource>();
        foreach (var code in GraphRule.Codes) services.AddSingleton<IRule>(new GraphRule(code));
        services.AddSingleton<GraphInventory>();
        services.AddSingleton<GraphMaintenanceService>();
        services.AddScoped<GraphQueryService>();
        services.AddScoped<SenderReleaseService>();
        if (config["Kella:ThreatIntelligence:Endpoint"] is { Length: > 0 } threatEndpoint)
        {
            if (!Uri.TryCreate(threatEndpoint, UriKind.Absolute, out var endpoint) ||
                endpoint.Scheme != Uri.UriSchemeHttps || endpoint.UserInfo.Length > 0 ||
                endpoint.Query.Length > 0 || endpoint.Fragment.Length > 0)
                throw new InvalidOperationException("The threat feed endpoint must be a fixed HTTPS URL.");
            services.AddSingleton(TimeProvider.System);
            services.AddSingleton<ThreatReputationCache>();
            services.AddSingleton<IThreatFeed>(sp => new HttpThreatFeed(
                new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }), endpoint, sp.GetRequiredService<TimeProvider>()));
        }
        if (config["Kella:HostMetrics:VictoriaMetricsUrl"] is { Length: > 0 } metricsUrl)
        {
            var address = new Uri(metricsUrl.TrimEnd('/') + "/", UriKind.Absolute);
            if (address.Scheme is not ("http" or "https") || address.Query.Length > 0 || address.Fragment.Length > 0)
                throw new InvalidOperationException("VictoriaMetricsUrl must be an HTTP or HTTPS base URL.");
            services.AddSingleton(_ => new VictoriaHostMetrics(new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
            {
                BaseAddress = address,
                Timeout = TimeSpan.FromSeconds(5),
            }));
        }
        return services;
    }

    /// <summary>Workers that consume the event bus. Hosted by Kella.Worker, or by the API in single-process dev mode.</summary>
    public static IServiceCollection AddKellaPipeline(this IServiceCollection services)
    {
        services.AddHostedService(sp => sp.GetRequiredService<GraphMaintenanceService>());
        services.AddSingleton<RuleEngineService>();
        services.AddHostedService(sp => sp.GetRequiredService<RuleEngineService>());
        services.AddHostedService(sp => sp.GetRequiredService<IpReputationService>());
        services.AddHostedService(sp => sp.GetRequiredService<Monitoring.ExpiryService>());
        services.AddHostedService(sp => sp.GetRequiredService<Monitoring.CveWatchService>());
        services.AddSingleton<BaselineWriterService>();
        services.AddHostedService(sp => sp.GetRequiredService<BaselineWriterService>());
        services.AddSingleton<ServerHealthMonitor>();
        services.AddHostedService(sp => sp.GetRequiredService<ServerHealthMonitor>());
        services.AddSingleton<HoldExpiryService>();
        services.AddHostedService(sp => sp.GetRequiredService<HoldExpiryService>());
        services.AddHostedService<PendingActionExpiryService>();
        services.AddHostedService(sp => sp.GetRequiredService<Monitoring.MonitorService>());
        services.AddSingleton<PlanRetentionService>();
        services.AddHostedService(sp => sp.GetRequiredService<PlanRetentionService>());
        services.AddHostedService<Alerting.AlertDeliveryWorker>();
        services.AddHostedService<WebWafActions>();
        if (services.Any(service => service.ServiceType == typeof(VictoriaHostMetrics)))
            services.AddHostedService<HostMetricsExportService>();
        if (services.Any(service => service.ServiceType == typeof(IThreatFeed)))
            services.AddHostedService<ThreatEnrichmentService>();
        return services;
    }
}
