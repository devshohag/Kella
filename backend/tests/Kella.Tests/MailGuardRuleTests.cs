using Kella.Core;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Rules;

namespace Kella.Tests;

public class MailGuardRuleTests
{
    private static readonly Guid Organization = Guid.NewGuid();
    private static readonly Guid Server = Guid.NewGuid();
    private static readonly DateTimeOffset T0 = DateTimeOffset.Parse("2026-11-15T03:00:00Z");

    private static KellaEvent Queue(int deferred) => new()
    {
        OrganizationId = Organization, ServerId = Server, Ts = T0,
        Module = Modules.Mail, Type = EventTypes.MailQueueSize,
        Attrs = new() { ["deferred"] = deferred.ToString() },
    };

    private static KellaEvent Local(string uid, DateTimeOffset at, Guid? organization = null) => new()
    {
        OrganizationId = organization ?? Organization, ServerId = Server, Ts = at,
        Module = Modules.Mail, Type = EventTypes.MailMessageQueued,
        Attrs = new() { ["origin"] = "local", ["uid"] = uid, ["sender"] = "www-data@web-01.example.test", ["authenticated"] = "false" },
    };

    [Theory]
    [InlineData(5, 1)]
    [InlineData(99, 10)]
    [InlineData(400, 100)]
    public void Queue_growth_ignores_small_queues_and_modest_growth(int deferred, int previous)
    {
        var match = new MailQueueGrowthRule().Evaluate(Queue(deferred), previous);
        Assert.NotNull(match);
        Assert.True(match.IsRecovery);
    }

    [Fact]
    public void Queue_growth_fires_above_floor_or_absolute_threshold()
    {
        var rule = new MailQueueGrowthRule();
        var grew = rule.Evaluate(Queue(450), 100);
        Assert.False(grew!.IsRecovery);
        Assert.Contains("grew from 100 to 450", grew.Summary);
        Assert.False(rule.Evaluate(Queue(5001), null)!.IsRecovery);
    }

    [Fact]
    public void Queue_growth_thresholds_are_configurable()
    {
        var rule = new MailQueueGrowthRule(absoluteThreshold: 1000, growthFactor: 2, growthFloor: 20);
        Assert.False(rule.Evaluate(Queue(25), 10)!.IsRecovery);
        Assert.True(rule.Evaluate(Queue(19), 5)!.IsRecovery);
        Assert.False(rule.Evaluate(Queue(1001), null)!.IsRecovery);
    }

    [Fact]
    public void Local_submission_spike_alerts_without_actions()
    {
        var rule = new MailLocalSubmissionSpikeRule(threshold: 100);
        RuleMatch? match = null;
        for (var i = 0; i < 101; i++)
        {
            match = rule.Evaluate(Local("33", T0.AddSeconds(i)));
            if (i < 100) Assert.Null(match);
        }
        Assert.NotNull(match);
        Assert.Equal(MailLocalSubmissionSpikeRule.RuleCode, match.RuleCode);
        Assert.Empty(match.Actions);
        Assert.Equal("33", match.Evidence["uid"]);
        Assert.Equal("101", match.Evidence["queuedCount"]);
    }

    [Fact]
    public void Local_submission_spike_is_per_uid_and_organization_and_ignores_smtp_mail()
    {
        var rule = new MailLocalSubmissionSpikeRule(threshold: 3);
        var other = Guid.NewGuid();
        for (var i = 0; i < 3; i++)
        {
            Assert.Null(rule.Evaluate(Local("33", T0.AddSeconds(i))));
            Assert.Null(rule.Evaluate(Local("1007", T0.AddSeconds(i))));
            Assert.Null(rule.Evaluate(Local("33", T0.AddSeconds(i), other)));
        }
        var smtp = Local("33", T0.AddSeconds(5));
        smtp.Attrs.Remove("origin");
        Assert.Null(rule.Evaluate(smtp));
        Assert.Null(rule.Evaluate(Local("33", T0.AddMinutes(11))));
        Assert.NotNull(rule.Evaluate(Local("1007", T0.AddSeconds(30))));
    }
}
