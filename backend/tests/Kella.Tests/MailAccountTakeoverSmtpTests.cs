using System;
using System.Threading;
using System.Threading.Tasks;
using Kella.Api;
using Kella.Core;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Rules;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Kella.Tests;

public class MailAccountTakeoverSmtpTests
{
    [Fact]
    public void Account_rule_requires_known_mailbox_and_twenty_distinct_ips()
    {
        var rule = new MailBruteForceAccountRule();
        var at = DateTimeOffset.UtcNow;
        var organization = Guid.NewGuid();
        var server = Guid.NewGuid();
        RuleMatchForFailures(null, 200, 20);
        RuleMatchForFailures("shared@example.test", 200, 1);
        RuleMatchForFailures("distributed@example.test", 199, 20);

        var match = rule.Evaluate(Failure(" Distributed@Example.Test ", "198.51.100.20", 200));
        Assert.NotNull(match);
        Assert.Equal("distributed@example.test", match.Evidence["mailbox"]);
        Assert.Equal("20", match.Evidence["distinctIps"]);
        Assert.Empty(match.Actions);

        void RuleMatchForFailures(string? mailbox, int count, int distinct)
        {
            for (var i = 0; i < count; i++)
                Assert.Null(rule.Evaluate(Failure(mailbox, $"198.51.100.{i % distinct + 1}", i)));
        }

        KellaEvent Failure(string? mailbox, string ip, int second) => new()
        {
            OrganizationId = organization, ServerId = server, Ts = at.AddSeconds(second),
            Module = Modules.Mail, Type = EventTypes.MailAuthFailed, SourceIp = ip,
            Attrs = mailbox is null ? [] : new() { ["user"] = mailbox }
        };
    }

    [Fact]
    public void New_country_requires_prior_known_history()
    {
        var rule = new MailNewCountryLoginRule();
        Assert.Null(rule.Evaluate("mail@example.test", "BD", []));
        Assert.Null(rule.Evaluate("mail@example.test", "BD", ["BD", "US"]));
        var match = rule.Evaluate("mail@example.test", "DE", ["BD"]);
        Assert.NotNull(match);
        Assert.Equal("DE", match.Evidence["country"]);
        Assert.Empty(match.Actions);
    }

    [Fact]
    public async Task Country_anomaly_and_auth_mail_spike_produce_one_reviewable_hold()
    {
        using var original = new WebApplicationFactory<Program>();
        using var factory = original.WithWebHostBuilder(builder => builder.UseEnvironment("Development")
            .UseSetting("ConnectionStrings:Postgres", "")
            .UseSetting("Kella:RunPipelineInApi", "true")
            .UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b")
            .UseSetting("Kella:Seed:OwnerPassword", "test-owner-password")
            .UseSetting("Kella:Commands:PrivateKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
        using var scope = factory.Services.CreateScope();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var bus = scope.ServiceProvider.GetRequiredService<IEventBus>();
        var organization = new Organization { Name = "Mail workflow fixture" };
        var server = new Server { OrganizationId = organization.Id, Name = "mail-fixture" };
        db.Organizations.Add(organization);
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organization.Id);
        db.Servers.Add(server);
        await db.SaveChangesAsync(timeout.Token);
        var at = DateTimeOffset.UtcNow.AddMinutes(-5);

        await Publish(EventTypes.MailAuthSucceeded, at, "BD");
        await Publish(EventTypes.MailAuthSucceeded, at.AddMinutes(1), "DE");
        for (var i = 0; i < 101; i++)
            await Publish(EventTypes.MailMessageQueued, at.AddMinutes(2).AddSeconds(i));

        while (!await db.Findings.AsNoTracking().AnyAsync(f => f.RuleCode == MailAccountTakeoverRule.RuleCode, timeout.Token))
            await Task.Delay(25, timeout.Token);

        var takeover = await db.Findings.AsNoTracking().SingleAsync(f => f.RuleCode == MailAccountTakeoverRule.RuleCode, timeout.Token);
        Assert.Equal(MailNewCountryLoginRule.RuleCode, takeover.Evidence["priorRule"]);
        Assert.Equal("101", takeover.Evidence["queuedCount"]);
        var hold = await db.Actions.AsNoTracking().SingleAsync(a => a.Kind == ActionKinds.HoldSender, timeout.Token);
        Assert.Equal(ActionStatus.PendingApproval, hold.Status);
        Assert.Equal(takeover.IncidentId, hold.IncidentId);

        async ValueTask Publish(string type, DateTimeOffset timestamp, string? country = null)
        {
            const string mailbox = "billing@example.test";
            await bus.PublishAsync(new KellaEvent
            {
                OrganizationId = organization.Id, ServerId = server.Id, Ts = timestamp, Module = Modules.Mail, Type = type,
                Attrs = country is null ? new() { ["authenticated"] = "true", ["sasl_username"] = mailbox }
                    : new() { ["country"] = country, ["user"] = mailbox }
            }, timeout.Token);
        }
    }
}
