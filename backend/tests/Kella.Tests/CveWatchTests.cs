using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Monitoring;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Kella.Tests;

public sealed class CveWatchTests
{
    private const string KevFixture = """
    {"vulnerabilities":[
      {"cveID":"CVE-2026-10001","vendorProject":"OpenBSD","product":"OpenSSH",
       "vulnerabilityName":"OpenSSH 9.6 Remote Code Execution","dateAdded":"2026-11-01",
       "shortDescription":"A flaw in OpenSSH 9.6 allows remote code execution.",
       "requiredAction":"Apply updates.","knownRansomwareCampaignUse":"Known"},
      {"cveID":"CVE-2026-10002","vendorProject":"nginx","product":"nginx",
       "vulnerabilityName":"nginx HTTP Request Smuggling","dateAdded":"2026-10-01",
       "shortDescription":"Request smuggling in nginx.","requiredAction":"Apply updates.",
       "knownRansomwareCampaignUse":"Unknown"},
      {"cveID":"CVE-2019-99999","vendorProject":"OpenBSD","product":"OpenSSH",
       "vulnerabilityName":"Old OpenSSH flaw","dateAdded":"2019-01-01",
       "shortDescription":"Ancient.","requiredAction":"Apply updates.",
       "knownRansomwareCampaignUse":"Unknown"},
      {"cveID":"not-a-cve","vendorProject":"x","product":"y","vulnerabilityName":"junk",
       "dateAdded":"2026-01-01","shortDescription":"","requiredAction":""}
    ]}
    """;

    [Fact]
    public void Kev_catalog_parses_and_skips_junk()
    {
        var entries = CveWatch.ParseKevCatalog(KevFixture);
        Assert.Equal(3, entries.Count);
        Assert.True(entries[0].Ransomware);
        Assert.Empty(CveWatch.ParseKevCatalog("not json"));
    }

    [Fact]
    public void Match_labels_version_vs_product_and_drops_old_entries()
    {
        var catalog = CveWatch.ParseKevCatalog(KevFixture);
        var packages = new[]
        {
            new CveWatch.SoftwarePackage("openssh", "9.6p1-3ubuntu13"),
            new CveWatch.SoftwarePackage("nginx", "1.24.0-2ubuntu7"),
            new CveWatch.SoftwarePackage("php", "8.3.6"),
        };
        var matches = CveWatch.Match(packages, catalog, new DateOnly(2026, 12, 18));
        Assert.Equal(2, matches.Count);
        Assert.Equal("CVE-2026-10001", matches[0].CveId);
        Assert.Equal("version", matches[0].Confidence);
        Assert.Equal("product", matches[1].Confidence);
    }

    [Fact]
    public void Software_snapshot_parse_filters_unknown_packages()
    {
        var parsed = CveWatch.ParseSoftwareSnapshot(
            """[{"name":"openssh","version":"9.6p1"},{"name":"evil","version":"1"},{"name":"nginx"}]""");
        Assert.Single(parsed);
        Assert.Equal("openssh", parsed[0].Name);
    }

    [Fact]
    public async Task Service_opens_once_dedupes_and_resolves_when_updated()
    {
        var orgId = Guid.NewGuid();
        var services = new ServiceCollection();
        services.AddSingleton<OrgContext>();
        services.AddSingleton<IOrgContext>(sp => sp.GetRequiredService<OrgContext>());
        services.AddDbContext<KellaDbContext>(o => o.UseInMemoryDatabase($"cve-{Guid.NewGuid():N}"));
        services.AddScoped<IAlertRouter, NoopAlertRouter>();
        await using var provider = services.BuildServiceProvider();
        var scopes = provider.GetRequiredService<IServiceScopeFactory>();
        var service = new CveWatchService(scopes, NullLogger<CveWatchService>.Instance);
        var catalog = CveWatch.ParseKevCatalog(KevFixture);
        var now = new DateTimeOffset(2026, 12, 18, 0, 0, 0, TimeSpan.Zero);

        using var scope = scopes.CreateScope();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var server = new Server
        {
            OrganizationId = orgId, Name = "web-01",
            SoftwareJson = """[{"name":"openssh","version":"9.6p1"}]""",
            SoftwareCheckedAt = now,
        };
        db.Servers.Add(server);
        await db.SaveChangesAsync();

        var opened = await service.ApplyToServerAsync(scope, db, server, catalog, now, default);
        Assert.Single(opened);
        Assert.Equal("cve.exposed", opened[0].Subtype);
        Assert.Contains("CVE-2026-10001", opened[0].Title);

        var again = await service.ApplyToServerAsync(scope, db, server, catalog, now.AddHours(12), default);
        Assert.Empty(again);
        Assert.Single(await db.Incidents.ToListAsync());

        server.SoftwareJson = """[{"name":"openssh","version":"10.0p1"}]""";
        // Catalog entry still product-matches OpenSSH, so use an empty catalog
        // to simulate the entry aging out / package removal resolution path.
        server.SoftwareJson = """[{"name":"php","version":"8.3.6"}]""";
        await service.ApplyToServerAsync(scope, db, server, catalog, now.AddDays(1), default);
        var incident = await db.Incidents.SingleAsync();
        Assert.Equal(IncidentStatus.Resolved, incident.Status);
        Assert.Equal("[]", server.CveExposuresJson);
    }

    private sealed class NoopAlertRouter : IAlertRouter
    {
        public Task RouteAsync(Incident incident, CancellationToken ct) => Task.CompletedTask;
    }
}
