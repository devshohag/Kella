using System.Text.Json;
using System.Security.Cryptography;
using Kella.Core;
using Kella.Core.Ai;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure;
using Kella.Infrastructure.Ai;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Kella.Infrastructure.Reports;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

namespace Kella.Tests;

public sealed class ReportingWorkflowTests
{
    [Fact]
    public async Task Normalized_guard_matches_reach_reports_with_or_without_provider_availability()
    {
        var services = new ServiceCollection();
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Kella:Commands:PrivateKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        }).Build();
        services.AddSingleton<IConfiguration>(config);
        services.AddLogging().AddKellaInfrastructure(config).AddKellaPipeline();
        await using var root = services.BuildServiceProvider();
        using var scope = root.CreateScope();
        var organization = new Organization { Name = "Reporting fixture", Language = "en" };
        organization.Settings[AiProviderSettings.SettingsKey] =
            JsonSerializer.Serialize(new AiProviderSettings(true, "ollama", "gemma3:4b"));
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organization.Id);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var engine = scope.ServiceProvider.GetRequiredService<RuleEngineService>();
        var now = DateTimeOffset.UtcNow;
        var cases = new (string Event, string Rule)[]
        {
            (EventTypes.SshAuthFailed, "server.ssh_brute"),
            (EventTypes.WindowsRdpFailed, "server.rdp_brute"),
            (EventTypes.MailMessageQueued, "mail.outbound_spike"),
            (EventTypes.WebRequestSummary, "web.spike"),
            (EventTypes.VoiceSipAuthFailed, "voice.sip_brute"),
            (EventTypes.DatabaseHealth, "database.health"),
            (EventTypes.DockerScanner, "container.scanner"),
            (EventTypes.KubernetesWarning, "kubernetes.warning"),
        };
        var emptyServer = new Server { OrganizationId = organization.Id, Name = "No evidence fixture" };
        db.Organizations.Add(organization);
        db.Servers.Add(emptyServer);
        var events = new List<(KellaEvent Event, string Rule)>();
        foreach (var (type, rule) in cases)
        {
            var server = new Server { OrganizationId = organization.Id, Name = rule };
            var evt = new KellaEvent
            {
                OrganizationId = organization.Id, ServerId = server.Id, Type = type, Module = type.Split('.')[0],
                Ts = now.AddMinutes(-1), Severity = Severity.Warning, Attrs = new() { ["count"] = "42" },
            };
            db.AddRange(server, evt);
            events.Add((evt, rule));
        }
        await db.SaveChangesAsync();
        foreach (var (evt, rule) in events)
            await engine.PersistMatchAsync(evt, new RuleMatch(rule, Severity.Warning, rule, "Observed by fixture",
                new Dictionary<string, string> { ["count"] = "42" }, []));
        var range = new ReportRange(now.AddHours(-1), now, "organization", null);
        var builder = new OperationalReports(db, scope.ServiceProvider.GetRequiredService<IOrgContext>());
        var reports = new ReportScope(organization.Id, null, null);

        var transport = new Fixture();
        var worker = new IncidentAnalysisWorker(root.GetRequiredService<IServiceScopeFactory>(), transport,
            NullLogger<IncidentAnalysisWorker>.Instance);
        await worker.ProcessOnceAsync(default);
        var before = (await builder.BuildAsync(reports, range, default))!;
        Assert.Equal(8, before.Incidents.Count);
        Assert.Equal(8, before.Findings.Count);
        Assert.Empty(before.AiAnalyses);
        transport.Available = true;
        for (var i = 0; i < 3; i++)
            await worker.ProcessOnceAsync(default);
        var after = (await builder.BuildAsync(reports, range, default))!;
        Assert.Equal(before.Incidents.ToArray(), after.Incidents.ToArray());
        Assert.Equal(5, after.AiAnalyses.Count);
        Assert.All(after.AiAnalyses, row => Assert.Equal("fixture", row.Provider));
        Assert.Equal(3, await db.IncidentAnalysisJobs.CountAsync(j => j.Status == AnalysisStatus.Unsupported));
        var empty = (await builder.BuildAsync(reports, range with { Kind = "server", TargetId = emptyServer.Id }, default))!;
        Assert.Empty(empty.Incidents);
        Assert.Empty(empty.Health);
        Assert.Empty(empty.AiAnalyses);
    }

    private sealed class Fixture : IAiProviderFactory, IAiProvider
    {
        public bool Available { get; set; }
        public string Name => "fixture";
        public IAiProvider? Create(Organization organization, AiProviderSettings settings) => Available ? this : null;

        public Task<AiAnalysis> AnalyzeIncidentAsync(string redactedContextJson, string language, CancellationToken ct)
        {
            using var input = JsonDocument.Parse(redactedContextJson);
            var reference = input.RootElement.GetProperty("evidence")[0].GetProperty("reference").GetString()!;
            return Task.FromResult(new AiAnalysis("Fixture explanation", "Bounded evidence", [], "See incident", "medium", [reference]));
        }
    }
}
