using Kella.Core;
using Kella.Infrastructure.Pipeline;

namespace Kella.Tests;

public sealed class ThreatReputationTests
{
    [Fact]
    public async Task Cache_is_scoped_and_enforces_quota_and_expiry()
    {
        var clock = new TestClock();
        var cache = new ThreatReputationCache(clock, 1);
        var feed = new TestFeed(clock);
        var first = Guid.NewGuid();
        var second = Guid.NewGuid();
        var ip = ThreatIndicator.Parse(IndicatorKind.Ip, "::ffff:192.0.2.10")!;
        var domain = ThreatIndicator.Parse(IndicatorKind.Domain, "EXAMPLE.COM.")!;
        Assert.Equal("192.0.2.10", ip.Value);
        Assert.Equal("example.com", domain.Value);
        Assert.Equal(new string('a', 64), ThreatIndicator.Parse(IndicatorKind.Sha256, new string('A', 64))!.Value);
        Assert.Null(ThreatIndicator.Parse(IndicatorKind.Domain, "https://example.com"));
        Assert.Equal(ReputationVerdict.Listed, (await cache.LookupAsync(first, feed, ip, default)).Verdict);
        Assert.Equal(ReputationVerdict.Listed, (await cache.LookupAsync(first, feed, ip, default)).Verdict);
        Assert.Equal(ReputationVerdict.Unavailable, (await cache.LookupAsync(first, feed, domain, default)).Verdict);
        Assert.Equal(ReputationVerdict.Listed, (await cache.LookupAsync(second, feed, ip, default)).Verdict);
        Assert.Equal(2, feed.Calls);
        clock.Now = clock.Now.AddMinutes(1);
        feed.Fail = true;
        Assert.Equal(ReputationVerdict.Unavailable, (await cache.LookupAsync(first, feed, ip, default)).Verdict);
        Assert.Equal(3, feed.Calls);
    }

    private sealed class TestClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UnixEpoch.AddDays(1);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class TestFeed(TimeProvider clock) : IThreatFeed
    {
        public string Source => "fixture";
        public int Calls { get; private set; }
        public bool Fail { get; set; }

        public Task<ThreatReputation> LookupAsync(ThreatIndicator indicator, CancellationToken ct)
        {
            Calls++;
            if (Fail) throw new HttpRequestException("fixture unavailable");
            var now = clock.GetUtcNow();
            return Task.FromResult(new ThreatReputation(Source, ReputationVerdict.Listed, now, 80, now.AddSeconds(15)));
        }
    }
}
