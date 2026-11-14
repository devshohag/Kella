using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Rules;

namespace Kella.Tests;

public sealed class SshRuleParametersTests
{
    [Fact]
    public void Configured_threshold_window_and_ttl_apply_per_organization()
    {
        var rule = new SshBruteForceRule();
        var org = Guid.NewGuid();
        var other = Guid.NewGuid();
        var server = Guid.NewGuid();
        var start = DateTimeOffset.UnixEpoch.AddDays(1);
        KellaEvent Hit(Guid organization, int minute) => new()
        {
            OrganizationId = organization, ServerId = server, Ts = start.AddMinutes(minute),
            Module = "server", Type = EventTypes.SshAuthFailed, SourceIp = "192.0.2.12",
        };
        var parameters = new SshRuleParameters(2, 1, 90);
        Assert.Null(rule.Evaluate(Hit(org, 0), parameters));
        Assert.Null(rule.Evaluate(Hit(org, 2), parameters));
        Assert.Null(rule.Evaluate(Hit(other, 3), parameters));
        Assert.Null(rule.Evaluate(Hit(org, 3)));
        var match = rule.Evaluate(Hit(org, 3), parameters);
        Assert.NotNull(match);
        Assert.Equal("90", Assert.Single(match.Actions).Params["ttlSec"]);
        Assert.Equal("1", match.Evidence["windowMinutes"]);
    }
}
