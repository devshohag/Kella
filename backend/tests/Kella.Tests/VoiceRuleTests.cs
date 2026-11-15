using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Rules;

namespace Kella.Tests;

public sealed class VoiceRuleTests
{
    [Fact]
    public void Sip_failures_from_a_shared_network_do_not_accumulate_across_trunks()
    {
        var rule = new SipBruteForceRule(3, 5);
        var organization = Guid.NewGuid();
        var server = Guid.NewGuid();
        var primary = Guid.NewGuid();
        var other = Guid.NewGuid();
        var at = DateTimeOffset.UtcNow;
        Assert.Null(rule.Evaluate(Failure(primary, at)));
        Assert.Null(rule.Evaluate(Failure(other, at)));
        Assert.Null(rule.Evaluate(Failure(primary, at.AddSeconds(1))));
        Assert.Null(rule.Evaluate(Failure(other, at.AddSeconds(1))));
        Assert.Equal(ActionMode.Approval, Assert.Single(rule.Evaluate(Failure(primary, at.AddSeconds(2)))!.Actions).Mode);
        for (var i = 0; i < 2; i++)
            Assert.Null(rule.Evaluate(Failure(null, at.AddSeconds(i))));
        Assert.Empty(rule.Evaluate(Failure(null, at.AddSeconds(2)))!.Actions);

        KellaEvent Failure(Guid? asset, DateTimeOffset time) => new()
        {
            OrganizationId = organization, ServerId = server, AssetId = asset, Ts = time,
            Type = EventTypes.VoiceSipAuthFailed, Module = Modules.Voice, SourceIp = asset.HasValue ? "192.0.2.7" : "::ffff:192.0.2.7"
        };
    }

    [Fact]
    public void Outbound_fraud_requires_configured_prefix_or_an_established_volume_baseline()
    {
        var rule = new TollFraudRule();
        var call = new KellaEvent { AssetId = Guid.NewGuid(), Type = EventTypes.VoiceCallStarted, Module = Modules.Voice,
            Attrs = new() { ["trunk"] = "fixture" } };
        Assert.Null(rule.Evaluate(call, "+880", 30, null, false));
        Assert.Null(rule.Evaluate(call, "+880", 30, 3, false));
        Assert.NotNull(rule.Evaluate(call, "+880", 31, 3, false));
        Assert.NotNull(rule.Evaluate(call, "+999", 1, null, true));
    }
}
