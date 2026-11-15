using System.Net;
using Kella.Api;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

namespace Kella.Tests;

public class DnsblSourceTests
{
    private static IpReputationService Service(MockDnsResolver dns, string? dqsKey) => new(
        null!, dns, NullLogger<IpReputationService>.Instance,
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["Kella:Mail:SpamhausDqsKey"] = dqsKey }).Build());

    [Fact]
    public async Task Spamhaus_is_never_queried_through_the_public_mirror()
    {
        var queries = new List<string>();
        var dns = new MockDnsResolver { ResolveHandler = q => { queries.Add(q); return []; } };
        var sources = await Service(dns, null).QuerySourcesAsync(IPAddress.Parse("198.51.100.25"), CancellationToken.None);
        Assert.Equal(["25.100.51.198.bl.spamcop.net"], queries);
        Assert.Equal(DnsblSourceResult.NotConfigured, sources.Single(s => s.Source == IpReputationService.SpamhausSource).Status);
        Assert.Equal(DnsblStatus.NotListed, IpReputationService.Verdict(sources).Status);
    }

    [Fact]
    public async Task Spamhaus_uses_the_dqs_key_and_reports_refusals_per_source()
    {
        const string key = "abcdefghijklmnopqrstuvwxyz0123";
        var queries = new List<string>();
        var dns = new MockDnsResolver
        {
            ResolveHandler = q =>
            {
                queries.Add(q);
                return q.EndsWith(".zen.dq.spamhaus.net") ? [IPAddress.Parse("127.255.255.250")] : [];
            }
        };
        var sources = await Service(dns, key).QuerySourcesAsync(IPAddress.Parse("198.51.100.25"), CancellationToken.None);
        Assert.Contains($"25.100.51.198.{key}.zen.dq.spamhaus.net", queries);
        var spamhaus = sources.Single(s => s.Source == IpReputationService.SpamhausSource);
        Assert.Equal(DnsblSourceResult.Refused, spamhaus.Status);
        Assert.Equal("127.255.255.250", spamhaus.ReturnCode);
        Assert.Equal(DnsblStatus.Unknown, IpReputationService.Verdict(sources).Status);

        dns.ResolveHandler = q => q.EndsWith(".zen.dq.spamhaus.net") ? [IPAddress.Parse("127.0.0.4")] : [];
        var listed = IpReputationService.Verdict(await Service(dns, key).QuerySourcesAsync(IPAddress.Parse("198.51.100.25"), CancellationToken.None));
        Assert.Equal((DnsblStatus.Listed, "127.0.0.4", IpReputationService.SpamhausSource), listed);
    }

    [Theory]
    [InlineData("short")]
    [InlineData("has.dots.in-the-key-value")]
    public async Task Invalid_dqs_keys_are_treated_as_not_configured(string key)
    {
        var queries = new List<string>();
        var dns = new MockDnsResolver { ResolveHandler = q => { queries.Add(q); return []; } };
        await Service(dns, key).QuerySourcesAsync(IPAddress.Parse("198.51.100.25"), CancellationToken.None);
        Assert.DoesNotContain(queries, q => q.Contains("spamhaus"));
    }

    [Fact]
    public async Task Source_history_extends_unchanged_verdicts_and_records_changes_and_failures()
    {
        var dns = new MockDnsResolver { ResolveHandler = _ => [] };
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:Postgres", "");
            b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
            b.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
            b.UseSetting("Kella:Commands:PrivateKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
            b.ConfigureServices(services => services.AddSingleton<IDnsResolver>(dns));
        });
        Guid org;
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var organization = new Organization { Name = "DNSBL history" };
            var server = new Server { OrganizationId = organization.Id, Name = "mail", Status = ServerStatus.Online };
            organization.Settings[MailSendingAddress.Key(server.Id)] = "198.51.100.26";
            db.AddRange(organization, server);
            await db.SaveChangesAsync();
            org = organization.Id;
        }
        var service = factory.Services.GetRequiredService<IpReputationService>();
        await service.CheckReputationAsync();
        await service.CheckReputationAsync();
        dns.ResolveHandler = _ => null;
        await service.CheckReputationAsync();

        using var check = factory.Services.CreateScope();
        var rows = await check.ServiceProvider.GetRequiredService<KellaDbContext>().IpReputationChecks.IgnoreQueryFilters()
            .Where(c => c.OrganizationId == org).OrderBy(c => c.FirstSeenAt).ToListAsync();
        var spamcop = rows.Where(r => r.Source == IpReputationService.SpamCopSource).ToList();
        Assert.Equal([DnsblSourceResult.NotListed, DnsblSourceResult.Error], spamcop.Select(r => r.Status));
        Assert.True(spamcop[0].LastSeenAt > spamcop[0].FirstSeenAt);
        Assert.Single(rows, r => r.Source == IpReputationService.SpamhausSource && r.Status == DnsblSourceResult.NotConfigured);
    }
}
