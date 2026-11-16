using System.Text.Json;
using Kella.Core;
using Kella.Core.Ai;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Ai;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

namespace Kella.Tests;

public sealed class IncidentAnalysisWorkerTests
{
    [Fact]
    public async Task Worker_persists_valid_analysis_and_rejects_an_unrelated_reference()
    {
        var services = new ServiceCollection();
        services.AddKellaInfrastructure(new ConfigurationBuilder().Build());
        await using var root = services.BuildServiceProvider();
        var organization = new Organization { Name = "Fixture", Language = "bn" };
        organization.Settings[AiProviderSettings.SettingsKey] =
            JsonSerializer.Serialize(new AiProviderSettings(true, "ollama", "gemma3:4b"));
        var incident = new Incident { OrganizationId = organization.Id, Number = 42, Type = "server", Title = "Password=fixture-only" };
        using (var scope = root.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organization.Id);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            db.AddRange(organization, incident);
            await db.SaveChangesAsync();
        }

        var fake = new Fixture();
        var worker = new IncidentAnalysisWorker(root.GetRequiredService<IServiceScopeFactory>(), fake,
            NullLogger<IncidentAnalysisWorker>.Instance);
        await worker.ProcessOnceAsync(default);
        await worker.ProcessOnceAsync(default);
        Assert.Equal(1, fake.Calls);

        using (var scope = root.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organization.Id);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var job = await db.IncidentAnalysisJobs.SingleAsync();
            Assert.Equal(AnalysisStatus.Succeeded, job.Status);
            Assert.Equal(1, job.ContextVersion);
            Assert.Contains("whatHappened", job.AnalysisJson);
            var current = await db.Incidents.SingleAsync();
            current.Severity = Severity.Critical;
            await db.SaveChangesAsync();
        }

        fake.InvalidReference = true;
        await worker.ProcessOnceAsync(default);
        using var verification = root.CreateScope();
        verification.ServiceProvider.GetRequiredService<OrgContext>().Set(organization.Id);
        var invalid = await verification.ServiceProvider.GetRequiredService<KellaDbContext>().IncidentAnalysisJobs.SingleAsync();
        Assert.Equal(2, fake.Calls);
        Assert.Equal(AnalysisStatus.Failed, invalid.Status);
        Assert.Null(invalid.AnalysisJson);
    }

    private sealed class Fixture : IAiProviderFactory, IAiProvider
    {
        public bool InvalidReference { get; set; }
        public int Calls { get; private set; }
        public string Name => "fixture";
        public IAiProvider Create(Organization organization, AiProviderSettings settings) => this;
        public Task<AiAnalysis> AnalyzeIncidentAsync(string redactedContextJson, string language, CancellationToken ct)
        {
            Assert.Equal("bn", language);
            Assert.DoesNotContain("fixture-only", redactedContextJson);
            Calls++;
            return Task.FromResult(new AiAnalysis("Fixture explanation", "No evidence", [], "Review original observations.", "low",
                InvalidReference ? ["finding:unrelated"] : []));
        }
    }
}
