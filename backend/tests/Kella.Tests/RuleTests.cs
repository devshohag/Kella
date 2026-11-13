using Kella.Core;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Rules;

namespace Kella.Tests;

public class RuleTests
{
    private static readonly Guid Server = Guid.NewGuid();
    private static readonly Guid Organization = Guid.NewGuid();

    [Fact]
    public void Ssh_windows_do_not_combine_organizations_for_the_same_server_and_ip()
    {
        var rule = new SshBruteForceRule();
        var at = DateTimeOffset.UtcNow;
        var other = Guid.NewGuid();
        for (var i = 0; i < 18; i++)
        {
            var evt = Failed("192.0.2.1", at.AddSeconds(i));
            if (i % 2 == 0) evt.OrganizationId = other;
            Assert.Null(rule.Evaluate(evt));
        }
        Assert.NotNull(rule.Evaluate(Failed("192.0.2.1", at.AddSeconds(18))));
    }

    private static KellaEvent Failed(string ip, DateTimeOffset at) => new()
    {
        OrganizationId = Organization, ServerId = Server, Ts = at,
        Module = Modules.Server, Type = EventTypes.SshAuthFailed, SourceIp = ip,
        Attrs = new() { ["user"] = "root" },
    };

    [Fact]
    public void Ssh_bruteforce_fires_on_tenth_failure_within_window()
    {
        var rule = new SshBruteForceRule();
        var t0 = DateTimeOffset.Parse("2026-11-08T02:00:00Z");

        for (var i = 0; i < 9; i++)
            Assert.Null(rule.Evaluate(Failed("45.148.10.92", t0.AddSeconds(i * 30))));

        var match = rule.Evaluate(Failed("45.148.10.92", t0.AddMinutes(5)));

        Assert.NotNull(match);
        Assert.Equal("ssh.bruteforce", match.RuleCode);
        var action = Assert.Single(match.Actions);
        Assert.Equal(ActionKinds.BlockIp, action.Kind);
        Assert.Equal("45.148.10.92", action.Params["ip"]);
        Assert.Equal(ActionMode.Auto, action.Mode);
    }

    [Fact]
    public void Ssh_bruteforce_ignores_failures_spread_beyond_window()
    {
        var rule = new SshBruteForceRule();
        var t0 = DateTimeOffset.Parse("2026-11-08T02:00:00Z");

        for (var i = 0; i < 20; i++)
            Assert.Null(rule.Evaluate(Failed("45.148.10.92", t0.AddMinutes(i * 2))));
    }

    [Fact]
    public void Ssh_bruteforce_counts_each_ip_separately()
    {
        var rule = new SshBruteForceRule();
        var t0 = DateTimeOffset.Parse("2026-11-08T02:00:00Z");

        for (var i = 0; i < 9; i++)
        {
            Assert.Null(rule.Evaluate(Failed("10.0.0.1", t0.AddSeconds(i))));
            Assert.Null(rule.Evaluate(Failed("10.0.0.2", t0.AddSeconds(i))));
        }
    }

    [Fact]
    public void Events_without_source_ip_are_ignored()
    {
        var rule = new MailBruteForceIpRule();
        var evt = Failed("x", DateTimeOffset.UtcNow);
        evt.SourceIp = null;
        Assert.Null(rule.Evaluate(evt));
    }

    [Fact]
    public void Mail_outbound_spike_fires_when_threshold_exceeded()
    {
        var rule = new MailOutboundSpikeRule(minSpikeCount: 5);
        var t0 = DateTimeOffset.Parse("2026-11-08T02:00:00Z");

        for (var i = 0; i < 4; i++)
        {
            var evt = new KellaEvent
            {
                OrganizationId = Organization,
                ServerId = Server,
                Ts = t0.AddSeconds(i * 10),
                Module = Modules.Mail,
                Type = EventTypes.MailMessageQueued,
                Attrs = new() { ["sender"] = "billing@rahmantraders.com", ["authenticated"] = "true" }
            };
            Assert.Null(rule.Evaluate(evt));
        }

        var spikeEvt = new KellaEvent
        {
            OrganizationId = Organization,
            ServerId = Server,
            Ts = t0.AddSeconds(50),
            Module = Modules.Mail,
            Type = EventTypes.MailMessageQueued,
            Attrs = new() { ["sender"] = "billing@rahmantraders.com", ["authenticated"] = "true" }
        };

        var match = rule.Evaluate(spikeEvt);
        Assert.NotNull(match);
        Assert.Equal("mail.outbound_spike", match.RuleCode);
        Assert.Equal(Severity.Critical, match.Severity);
        Assert.Contains(match.Actions, a => a.Kind == ActionKinds.HoldSender && a.Mode == ActionMode.Auto);
    }

    [Fact]
    public void Mail_outbound_spike_uses_baseline_p95_when_available()
    {
        var baselines = new InMemoryBaselineProvider();
        var orgId = Guid.NewGuid();
        var t0 = DateTimeOffset.Parse("2026-11-08T02:00:00Z");
        var utc = t0.UtcDateTime;
        int dayIndex = ((int)utc.DayOfWeek + 6) % 7;
        int hourOfWeek = (dayIndex * 24) + utc.Hour;

        // Baseline p95 is 10 messages/hour. 20x baseline = 200 messages needed!
        baselines.SetBaseline(orgId, "mailbox", $"{Server}:highvolume@provider.com", hourOfWeek, 10.0);

        var rule = new MailOutboundSpikeRule(minSpikeCount: 100, baselines: baselines);

        // 105 messages is > 100, but <= 200 (20x p95), so it should NOT fire
        RuleMatch? lastMatch = null;
        for (var i = 0; i < 105; i++)
        {
            var evt = new KellaEvent
            {
                OrganizationId = orgId,
                ServerId = Server,
                Ts = t0.AddSeconds(i),
                Module = Modules.Mail,
                Type = EventTypes.MailMessageQueued,
                Attrs = new() { ["sender"] = "highvolume@provider.com", ["authenticated"] = "true" }
            };
            lastMatch = rule.Evaluate(evt);
        }
        Assert.Null(lastMatch);

        // Continue until > 200 (e.g. 201 messages total) -> now it MUST fire
        for (var i = 105; i < 201; i++)
        {
            var evt = new KellaEvent
            {
                OrganizationId = orgId,
                ServerId = Server,
                Ts = t0.AddSeconds(i),
                Module = Modules.Mail,
                Type = EventTypes.MailMessageQueued,
                Attrs = new() { ["sender"] = "highvolume@provider.com", ["authenticated"] = "true" }
            };
            lastMatch = rule.Evaluate(evt);
        }

        Assert.NotNull(lastMatch);
        Assert.Equal("mail.outbound_spike", lastMatch!.RuleCode);
    }

    [Fact]
    public void Mail_account_takeover_does_not_fire_from_outbound_messages_alone()
    {
        var rule = new MailAccountTakeoverRule(minOutboundSpike: 5);
        var t0 = DateTimeOffset.Parse("2026-11-08T02:00:00Z");

        // Send 10 outbound messages without ANY auth failures
        for (var i = 0; i < 10; i++)
        {
            var queueEvt = new KellaEvent
            {
                OrganizationId = Organization,
                ServerId = Server,
                Ts = t0.AddSeconds(i * 10),
                Module = Modules.Mail,
                Type = EventTypes.MailMessageQueued,
                Attrs = new() { ["sender"] = "normal@user.com", ["authenticated"] = "true" }
            };
            Assert.Null(rule.Evaluate(queueEvt));
        }

        // Now simulate 5 auth failures for hacked@user.com
        for (var i = 0; i < 5; i++)
        {
            var authFail = new KellaEvent
            {
                OrganizationId = Organization,
                ServerId = Server,
                Ts = t0.AddMinutes(10).AddSeconds(i * 5),
                Module = Modules.Mail,
                Type = EventTypes.MailAuthFailed,
                Attrs = new() { ["user"] = "hacked@user.com" }
            };
            Assert.Null(rule.Evaluate(authFail));
        }

        // Then send outbound spike for hacked@user.com
        for (var i = 0; i < 4; i++)
        {
            var queueEvt = new KellaEvent
            {
                OrganizationId = Organization,
                ServerId = Server,
                Ts = t0.AddMinutes(15).AddSeconds(i * 5),
                Module = Modules.Mail,
                Type = EventTypes.MailMessageQueued,
                Attrs = new() { ["sender"] = "hacked@user.com", ["authenticated"] = "true" }
            };
            Assert.Null(rule.Evaluate(queueEvt));
        }

        var triggerEvt = new KellaEvent
        {
            OrganizationId = Organization,
            ServerId = Server,
            Ts = t0.AddMinutes(16),
            Module = Modules.Mail,
            Type = EventTypes.MailMessageQueued,
            Attrs = new() { ["sender"] = "hacked@user.com", ["authenticated"] = "true" }
        };

        var match = rule.Evaluate(triggerEvt);
        Assert.NotNull(match);
        Assert.Equal("mail.account_takeover", match.RuleCode);
        Assert.Equal(Severity.Critical, match.Severity);
        Assert.Single(match.Actions);
        Assert.Contains(match.Actions, a => a.Kind == ActionKinds.HoldSender && a.Mode == ActionMode.Auto);
    }

    [Fact]
    public void Mail_account_takeover_returns_only_hold_sender_auto_action()
    {
        var rule = new MailAccountTakeoverRule(minOutboundSpike: 1);
        var t0 = DateTimeOffset.Parse("2026-11-08T02:00:00Z");

        for (var i = 0; i < 5; i++)
        {
            rule.Evaluate(new KellaEvent
            {
                OrganizationId = Organization,
                ServerId = Server,
                Ts = t0.AddSeconds(i),
                Module = Modules.Mail,
                Type = EventTypes.MailAuthFailed,
                Attrs = new() { ["user"] = "victim@example.com" }
            });
        }

        var match = rule.Evaluate(new KellaEvent
        {
            OrganizationId = Organization,
            ServerId = Server,
            Ts = t0.AddSeconds(10),
            Module = Modules.Mail,
            Type = EventTypes.MailMessageQueued,
            Attrs = new() { ["sender"] = "victim@example.com", ["authenticated"] = "true" }
        });

        Assert.NotNull(match);
        Assert.Single(match.Actions);
        var action = match.Actions[0];
        Assert.Equal(ActionKinds.HoldSender, action.Kind);
        Assert.Equal(ActionMode.Auto, action.Mode);
        Assert.DoesNotContain(match.Actions, a => a.Mode == ActionMode.Approval);
    }

    [Fact]
    public void Incoming_messages_without_authenticated_true_do_not_trigger_outbound_spike()
    {
        var rule = new MailOutboundSpikeRule(minSpikeCount: 100);
        var t0 = DateTimeOffset.UtcNow;
        RuleMatch? match = null;

        // 500 incoming messages from external sender without authentication
        for (int i = 0; i < 500; i++)
        {
            var evt = new KellaEvent
            {
                OrganizationId = Organization,
                ServerId = Server,
                Ts = t0.AddSeconds(i),
                Module = Modules.Mail,
                Type = EventTypes.MailMessageQueued,
                Attrs = new()
                {
                    ["sender"] = "external@sender.com",
                    ["authenticated"] = "false"
                }
            };
            match = rule.Evaluate(evt);
            if (match != null) break;
        }

        Assert.Null(match);
    }

    [Fact]
    public void Authenticated_messages_trigger_outbound_spike_and_hold_sender_uses_sasl_username()
    {
        var rule = new MailOutboundSpikeRule(minSpikeCount: 100);
        var t0 = DateTimeOffset.UtcNow;
        RuleMatch? match = null;

        // 500 authenticated messages from our user with spoofed envelope sender
        for (int i = 0; i < 500; i++)
        {
            var evt = new KellaEvent
            {
                OrganizationId = Organization,
                ServerId = Server,
                Ts = t0.AddSeconds(i),
                Module = Modules.Mail,
                Type = EventTypes.MailMessageQueued,
                Attrs = new()
                {
                    ["sender"] = "spoofed@external.com",
                    ["sasl_username"] = "legit@ourcompany.com",
                    ["authenticated"] = "true"
                }
            };
            match = rule.Evaluate(evt);
            if (match != null) break;
        }

        Assert.NotNull(match);
        var holdAction = Assert.Single(match.Actions);
        Assert.Equal(ActionKinds.HoldSender, holdAction.Kind);
        Assert.Equal("legit@ourcompany.com", holdAction.Params["sender"]);
    }
}
