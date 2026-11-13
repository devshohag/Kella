using Kella.Core.Rules;

namespace Kella.Tests;

public sealed class SlidingWindowTests
{
    [Fact]
    public void Out_of_order_hits_respect_the_watermark_and_historical_counts()
    {
        var counter = new SlidingWindowCounter(TimeSpan.FromMinutes(10));
        var at = DateTimeOffset.UnixEpoch.AddHours(1);
        Assert.Equal(1, counter.Add("key", at));
        Assert.Equal(2, counter.Add("key", at.AddMinutes(-5)));
        Assert.Equal(0, counter.Add("key", at.AddMinutes(-11)));
        Assert.Equal(1, counter.Count("key", at.AddMinutes(-1)));
        Assert.Equal(2, counter.Add("key", at.AddMinutes(6)));
        counter.Reset("key");
        Assert.Equal(0, counter.Add("key", at.AddMinutes(-5)));
    }

    [Fact]
    public void Key_and_hit_caps_evict_the_least_recent_key_and_oldest_hit()
    {
        var counter = new SlidingWindowCounter(TimeSpan.FromMinutes(10), maxKeys: 2, maxHitsPerKey: 2);
        var at = DateTimeOffset.UnixEpoch.AddHours(1);
        counter.Add("first", at);
        counter.Add("second", at);
        counter.Add("first", at.AddSeconds(1));
        Assert.Equal(2, counter.Add("first", at.AddSeconds(2)));
        counter.Add("third", at);
        Assert.Equal(0, counter.Count("second", at));
        Assert.Equal(2, counter.Count("first", at.AddSeconds(2)));
    }
}
