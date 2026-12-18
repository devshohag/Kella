using Kella.Api.Endpoints;
using Kella.Core;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Kella.Tests;

public class OwnIpSafetyTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly WebApplicationFactory<Program> _factory;

    public OwnIpSafetyTests(WebApplicationFactory<Program> factory)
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

    [Theory]
    [InlineData("192.168.1.5")]
    [InlineData("100.64.1.5")]
    [InlineData("169.254.1.5")]
    [InlineData("fd00::5")]
    [InlineData("224.0.0.1")]
    [InlineData("45.148.10.92")] // server's own public IP below
    public void Private_and_own_addresses_are_not_blockable(string ip)
    {
        Assert.False(ActionPreconditions.Allows(ActionKinds.BlockIp,
            new Dictionary<string, string> { ["ip"] = ip, ["ttlSec"] = "86400" },
            serverIp: "45.148.10.92", allowlist: []));
    }

    [Fact]
    public void Install_command_carries_allowlist_to_agent_config()
    {
        Assert.Equal(
            "curl -fsSL https://app.kella.example/install.sh | sudo sh -s -- --key kella_abc --allow-ip 203.0.113.10/32 --allow-ip 2001:db8::/48",
            InstallEndpoints.InstallCommand("https://app.kella.example", "kella_abc",
                ["203.0.113.10/32", "2001:db8::/48"]));
    }

    [Fact]
    public async Task Trusted_ssh_ip_alerts_without_auto_block_and_repeat_offender_escalates()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var service = scope.ServiceProvider.GetRequiredService<RuleEngineService>();
        var org = new Organization { Name = "Own IP Safety Org" };
        db.Organizations.Add(org);
        var server = new Server { OrganizationId = org.Id, Name = "srv-own-ip", PublicIp = "45.148.10.1" };
        db.Servers.Add(server);
        var now = DateTimeOffset.UtcNow;
        db.Events.Add(new KellaEvent
        {
            OrganizationId = org.Id, ServerId = server.Id, Ts = now.AddDays(-2),
            Module = Modules.Server, Type = EventTypes.SshAuthSucceeded,
            SourceIp = "203.0.113.10", Attrs = new() { ["user"] = "deploy" },
        });
        db.Actions.Add(new KellaAction
        {
            OrganizationId = org.Id, ServerId = server.Id, Kind = ActionKinds.BlockIp,
            Params = new() { ["ip"] = "198.51.100.77", ["ttlSec"] = "86400" },
            Mode = ActionMode.Auto, Status = ActionStatus.Succeeded,
            CreatedAt = now.AddDays(-2), ExpiresAt = now.AddDays(-1),
        });
        await db.SaveChangesAsync();

        RuleMatch Match(string ip) => new(
            "ssh.bruteforce", Severity.Warning, $"SSH password guessing from {ip}",
            $"10 failed logins from {ip} in 10 minutes.",
            new Dictionary<string, string> { ["sourceIp"] = ip },
            [new SuggestedAction(ActionKinds.BlockIp,
                new Dictionary<string, string> { ["ip"] = ip, ["ttlSec"] = "86400" },
                ActionMode.Auto, $"Block {ip} for 24 hours")]);
        KellaEvent Event(string ip) => new()
        {
            OrganizationId = org.Id, ServerId = server.Id, Ts = now, Module = Modules.Server,
            Type = EventTypes.SshAuthFailed, SourceIp = ip,
        };

        await service.PersistMatchAsync(Event("203.0.113.10"), Match("203.0.113.10"));
        await service.PersistMatchAsync(Event("198.51.100.77"), Match("198.51.100.77"));

        var actions = await db.Actions.IgnoreQueryFilters()
            .Where(a => a.OrganizationId == org.Id && a.Kind == ActionKinds.BlockIp)
            .OrderBy(a => a.CreatedAt).ToListAsync();
        Assert.Equal(2, actions.Count); // prior repeat block + escalated block; trusted IP created none
        Assert.Equal("259200", actions[1].Params["ttlSec"]); // 24h -> 72h
        Assert.Contains("repeat offender", actions[1].Label);
        var incident = await db.Incidents.IgnoreQueryFilters()
            .SingleAsync(i => i.OrganizationId == org.Id);
        Assert.Contains("Not auto-blocked", incident.Summary);
        Assert.Contains("successful SSH login", incident.Summary);
    }
}
