using System.Net;
using System.Net.Http.Json;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Monitoring;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

// Lite step L5: SSL/domain expiry alerts and IP blacklist surface.
public class ExpiryTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly WebApplicationFactory<Program> _factory = factory.WithWebHostBuilder(b =>
    {
        b.UseEnvironment("Development");
        b.UseSetting("ConnectionStrings:Postgres", "");
        b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
        b.UseSetting("Kella:Jwt:SecureCookies", "false");
        b.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
        b.UseSetting("Kella:Edition", "Lite");
    });

    [Fact]
    public void Thresholds_fire_once_at_30_7_1_days()
    {
        var now = DateTimeOffset.UtcNow;
        Assert.Empty(ExpiryService.ThresholdsDue(now.AddDays(40), now, ""));
        Assert.Equal([30], ExpiryService.ThresholdsDue(now.AddDays(20), now, ""));
        Assert.Equal([7], ExpiryService.ThresholdsDue(now.AddDays(6), now, "30"));
        Assert.Equal([1], ExpiryService.ThresholdsDue(now.AddHours(12), now, "30,7"));
        Assert.Empty(ExpiryService.ThresholdsDue(now.AddHours(12), now, "30,7,1"));
    }

    [Fact]
    public void Rdap_expiry_and_registrable_domain_parse()
    {
        var json = """{"events":[{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"},""" +
                   """{"eventAction":"expiration","eventDate":"2027-03-04T05:06:07Z"}]}""";
        Assert.Equal(new DateTimeOffset(2027, 3, 4, 5, 6, 7, TimeSpan.Zero),
            ExpiryService.ParseRdapExpiry(json));
        Assert.Null(ExpiryService.ParseRdapExpiry("{}"));
        Assert.Equal("example.com", ExpiryService.RegistrableDomain("www.shop.example.com"));
        Assert.Equal("example.com", ExpiryService.RegistrableDomain("example.com"));
    }

    [Fact]
    public async Task Expiry_alert_is_deduped_and_resets_after_renewal()
    {
        Guid orgId, monitorId;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            orgId = await db.Organizations.OrderBy(o => o.CreatedAt).Select(o => o.Id).FirstAsync();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var monitor = new UptimeMonitor
            {
                OrganizationId = orgId, Name = $"expiry-{Guid.NewGuid():N}",
                Kind = MonitorKind.Http, Target = "https://example.com", IntervalSec = 300,
            };
            db.Monitors.Add(monitor);
            await db.SaveChangesAsync();
            monitorId = monitor.Id;
        }
        var service = _factory.Services.GetRequiredService<ExpiryService>();
        var now = DateTimeOffset.UtcNow;
        for (var i = 0; i < 2; i++)
        {
            using var scope = _factory.Services.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var monitor = await db.Monitors.FirstAsync(m => m.Id == monitorId);
            await service.ApplyExpiryAsync(scope, db, monitor, now.AddDays(6), now.AddDays(20), now, default);
        }
        using (var scope = _factory.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var incidents = await db.Incidents
                .Where(i => i.Subtype == "ssl.expiring" || i.Subtype == "domain.expiring")
                .Where(i => i.Summary.Contains("example.com")).ToListAsync();
            Assert.Equal(2, incidents.Count); // one SSL (7d) + one domain (30d), no duplicates
            // Renewal moves expiry out and resets thresholds.
            var monitor = await db.Monitors.FirstAsync(m => m.Id == monitorId);
            await service.ApplyExpiryAsync(scope, db, monitor, now.AddDays(300), null, now, default);
            Assert.Equal("", monitor.SslAlertsSent);
        }
    }

    [Fact]
    public async Task Blacklist_endpoint_shows_reputation_and_history()
    {
        Guid orgId;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            orgId = await db.Organizations.OrderBy(o => o.CreatedAt).Select(o => o.Id).FirstAsync();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var server = new Server
            {
                OrganizationId = orgId, Name = $"bl-{Guid.NewGuid():N}", PublicIp = "203.0.113.10",
            };
            db.Servers.Add(server);
            db.IpReputations.Add(new IpReputation
            {
                OrganizationId = orgId, ServerId = server.Id, Ip = "203.0.113.10",
                Listed = true, ReturnCode = "127.0.0.2",
                ListedSince = DateTimeOffset.UtcNow, LastChecked = DateTimeOffset.UtcNow,
            });
            db.IpReputationChecks.Add(new IpReputationCheck
            {
                OrganizationId = orgId, ServerId = server.Id, Ip = "203.0.113.10",
                Source = "bl.spamcop.net", Status = "listed", ReturnCode = "127.0.0.2",
                FirstSeenAt = DateTimeOffset.UtcNow, LastSeenAt = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
        }
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Kella-Request", "1");
        var data = await client.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/blacklist");
        Assert.Contains(data.GetProperty("reputations").EnumerateArray(),
            r => r.GetProperty("ip").GetString() == "203.0.113.10" && r.GetProperty("listed").GetBoolean());
        Assert.Contains(data.GetProperty("history").EnumerateArray(),
            h => h.GetProperty("source").GetString() == "bl.spamcop.net");
    }
}
