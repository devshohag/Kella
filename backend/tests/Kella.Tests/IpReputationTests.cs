using System;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Kella.Api;
using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Kella.Tests;

public class IpReputationTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly WebApplicationFactory<Program> _factory;

    public IpReputationTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory.WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:Postgres", "");
            b.UseSetting("Kella:RunPipelineInApi", "true");
            b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
            b.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
            b.UseSetting("Kella:Commands:PrivateKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        });
    }

    [Fact]
    public async Task IpReputation_lifecycle_transitions_and_restart_idempotency()
    {
        var mockDns = new MockDnsResolver();
        mockDns.ResolveHandler = _ => [IPAddress.Parse("127.0.0.2")];

        using var factory = _factory.WithWebHostBuilder(b =>
        {
            b.ConfigureServices(services =>
            {
                services.AddSingleton<IDnsResolver>(mockDns);
            });
        });

        Guid orgId;
        Guid serverId;
        var publicIp = "198.51.100.25";

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var org = new Organization { Name = "Reputation Org" };
            db.Organizations.Add(org);
            var server = new Server
            {
                OrganizationId = org.Id,
                Name = "srv-mail",
                PublicIp = "192.0.2.19",
                Status = ServerStatus.Online
            };
            db.Servers.Add(server);
            org.Settings[MailSendingAddress.Key(server.Id)] = publicIp;
            await db.SaveChangesAsync();

            orgId = org.Id;
            serverId = server.Id;
        }

        using (var scope = factory.Services.CreateScope())
        {
            var service = scope.ServiceProvider.GetRequiredService<IpReputationService>();

            // 1. First run lists -> one incident
            await service.CheckReputationAsync();

            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var incidents = await db.Incidents.IgnoreQueryFilters().Where(i => i.OrganizationId == orgId).ToListAsync();
            Assert.Single(incidents);
            Assert.Equal(IncidentStatus.Open, incidents[0].Status);

            var rep = await db.IpReputations.AsNoTracking().IgnoreQueryFilters().FirstAsync(r => r.OrganizationId == orgId && r.Ip == publicIp);
            Assert.True(rep.Listed);
            Assert.Equal("127.0.0.2", rep.ReturnCode);
            var firstChecked = rep.LastChecked;

            await Task.Delay(50);

            // 2. Second run -> no new incident and last_checked updated
            await service.CheckReputationAsync();

            incidents = await db.Incidents.AsNoTracking().IgnoreQueryFilters().Where(i => i.OrganizationId == orgId).ToListAsync();
            Assert.Single(incidents); // Still 1 incident

            var repSecond = await db.IpReputations.AsNoTracking().IgnoreQueryFilters().FirstAsync(r => r.OrganizationId == orgId && r.Ip == publicIp);
            Assert.True(repSecond.LastChecked > firstChecked);

            // 3. Resolve transition: DNS now returns empty (not listed) -> resolves incident
            mockDns.ResolveHandler = _ => Array.Empty<IPAddress>();
            await service.CheckReputationAsync();

            var repThird = await db.IpReputations.AsNoTracking().IgnoreQueryFilters().FirstAsync(r => r.OrganizationId == orgId && r.Ip == publicIp);
            Assert.False(repThird.Listed);

            var resolvedInc = await db.Incidents.AsNoTracking().IgnoreQueryFilters().FirstAsync(i => i.OrganizationId == orgId);
            Assert.Equal(IncidentStatus.Resolved, resolvedInc.Status);
            Assert.NotNull(resolvedInc.ResolvedAt);

            // 4. IP gets listed again -> opens new incident (total 2)
            mockDns.ResolveHandler = _ => [IPAddress.Parse("127.0.0.3")];
            await service.CheckReputationAsync();

            incidents = await db.Incidents.AsNoTracking().IgnoreQueryFilters().Where(i => i.OrganizationId == orgId).ToListAsync();
            Assert.Equal(2, incidents.Count);
        }

        // 5. Restart (new service instance with same DB) -> no duplicate incident!
        using (var scope = factory.Services.CreateScope())
        {
            var newServiceInstance = new IpReputationService(
                scope.ServiceProvider.GetRequiredService<IServiceScopeFactory>(),
                mockDns,
                scope.ServiceProvider.GetRequiredService<ILogger<IpReputationService>>());

            await newServiceInstance.CheckReputationAsync();

            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var incidents = await db.Incidents.IgnoreQueryFilters().Where(i => i.OrganizationId == orgId).ToListAsync();
            Assert.Equal(2, incidents.Count); // Still exactly 2 incidents!
        }
    }

    [Fact]
    public async Task Delisting_resolves_only_the_dnsbl_incident()
    {
        var mockDns = new MockDnsResolver();
        mockDns.ResolveHandler = _ => Array.Empty<IPAddress>();

        using var factory = _factory.WithWebHostBuilder(b =>
        {
            b.ConfigureServices(services =>
            {
                services.AddSingleton<IDnsResolver>(mockDns);
            });
        });

        var publicIp = "198.51.100.77";
        Guid takeoverId;
        Guid dnsblIncidentId;

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var org = new Organization { Name = "Delist Scope Org" };
            db.Organizations.Add(org);
            var server = new Server
            {
                OrganizationId = org.Id,
                Name = "srv-delist-scope",
                PublicIp = "192.0.2.19",
                Status = ServerStatus.Online
            };
            db.Servers.Add(server);
            org.Settings[MailSendingAddress.Key(server.Id)] = publicIp;

            var dnsblIncident = new Incident
            {
                OrganizationId = org.Id,
                ServerId = server.Id,
                Number = 5201,
                Type = "mail",
                Subtype = "mail.ip_reputation",
                Severity = Severity.Warning,
                Title = $"Sending IP {publicIp} listed on DNSBL",
                OpenedAt = DateTimeOffset.UtcNow.AddHours(-1),
                Status = IncidentStatus.Open
            };
            var takeover = new Incident
            {
                OrganizationId = org.Id,
                ServerId = server.Id,
                Number = 5202,
                Type = "mail",
                Subtype = "mail.account_takeover",
                Severity = Severity.Critical,
                Title = "Mail account takeover",
                OpenedAt = DateTimeOffset.UtcNow.AddMinutes(-5),
                Status = IncidentStatus.Open
            };
            db.Incidents.AddRange(dnsblIncident, takeover);
            db.IpReputations.Add(new IpReputation
            {
                OrganizationId = org.Id,
                ServerId = server.Id,
                Ip = publicIp,
                Listed = true,
                ReturnCode = "127.0.0.2",
                IncidentId = dnsblIncident.Id,
                ListedSince = DateTimeOffset.UtcNow.AddHours(-1),
                LastChecked = DateTimeOffset.UtcNow.AddMinutes(-15)
            });
            await db.SaveChangesAsync();
            takeoverId = takeover.Id;
            dnsblIncidentId = dnsblIncident.Id;
        }

        using (var scope = factory.Services.CreateScope())
        {
            var service = scope.ServiceProvider.GetRequiredService<IpReputationService>();
            await service.CheckReputationAsync();
        }

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var takeover = await db.Incidents.AsNoTracking().IgnoreQueryFilters().FirstAsync(i => i.Id == takeoverId);
            Assert.Equal(IncidentStatus.Open, takeover.Status);

            var dnsbl = await db.Incidents.AsNoTracking().IgnoreQueryFilters().FirstAsync(i => i.Id == dnsblIncidentId);
            Assert.Equal(IncidentStatus.Resolved, dnsbl.Status);

            var rep = await db.IpReputations.AsNoTracking().IgnoreQueryFilters()
                .FirstAsync(r => r.OrganizationId == dnsbl.OrganizationId && r.Ip == publicIp);
            Assert.Null(rep.IncidentId);
        }
    }

    private sealed class ThrowingAlertRouter : IAlertRouter
    {
        public Task RouteAsync(Incident incident, CancellationToken ct)
        {
            throw new InvalidOperationException("AlertRouter failure simulation");
        }
    }

    [Fact]
    public async Task Router_throws_does_not_abort_loop_and_contained_incidents_are_resolved_on_delist()
    {
        var mockDns = new MockDnsResolver();
        mockDns.ResolveHandler = _ => [IPAddress.Parse("127.0.0.2")];

        using var factory = _factory.WithWebHostBuilder(b =>
        {
            b.ConfigureServices(services =>
            {
                services.AddSingleton<IDnsResolver>(mockDns);
                services.AddScoped<IAlertRouter, ThrowingAlertRouter>();
            });
        });

        Guid orgId;
        Guid srv1Id;
        Guid srv2Id;
        var ip1 = "198.51.100.11";
        var ip2 = "198.51.100.22";

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var org = new Organization { Name = "Router Throw Org" };
            db.Organizations.Add(org);
            var srv1 = new Server { OrganizationId = org.Id, Name = "srv-1", PublicIp = ip1, Status = ServerStatus.Online };
            var srv2 = new Server { OrganizationId = org.Id, Name = "srv-2", PublicIp = ip2, Status = ServerStatus.Online };
            db.Servers.AddRange(srv1, srv2);
            org.Settings[MailSendingAddress.Key(srv1.Id)] = ip1;
            org.Settings[MailSendingAddress.Key(srv2.Id)] = ip2;
            await db.SaveChangesAsync();

            orgId = org.Id;
            srv1Id = srv1.Id;
            srv2Id = srv2.Id;
        }

        using (var scope = factory.Services.CreateScope())
        {
            var service = scope.ServiceProvider.GetRequiredService<IpReputationService>();

            // When router throws, CheckReputationAsync must NOT abort:
            // BOTH srv1 and srv2 must be checked and have their state saved in IpReputations!
            await service.CheckReputationAsync();

            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var reps = await db.IpReputations.IgnoreQueryFilters().Where(r => r.OrganizationId == orgId).ToListAsync();

            Assert.Equal(2, reps.Count);
            Assert.Contains(reps, r => r.Ip == ip1 && r.Listed);
            Assert.Contains(reps, r => r.Ip == ip2 && r.Listed);

            // Change one incident's status to Contained
            var inc1 = await db.Incidents.IgnoreQueryFilters().FirstAsync(i => i.OrganizationId == orgId && i.ServerId == srv1Id);
            inc1.Status = IncidentStatus.Contained;
            await db.SaveChangesAsync();

            // Delist
            mockDns.ResolveHandler = _ => Array.Empty<IPAddress>();
            await service.CheckReputationAsync();

            // Assert inc1 (which was Contained) is now Resolved!
            var updatedInc1 = await db.Incidents.AsNoTracking().IgnoreQueryFilters().FirstAsync(i => i.Id == inc1.Id);
            Assert.Equal(IncidentStatus.Resolved, updatedInc1.Status);
            Assert.NotNull(updatedInc1.ResolvedAt);
        }
    }
}

public class MockDnsResolver : IDnsResolver
{
    public Func<string, IPAddress[]?>? ResolveHandler { get; set; }

    public Task<IPAddress[]?> ResolveAsync(string query, CancellationToken ct = default)
    {
        var result = ResolveHandler != null ? ResolveHandler(query) : Array.Empty<IPAddress>();
        return Task.FromResult(result);
    }
}
