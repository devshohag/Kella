using Kella.Core;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Rules;

namespace Kella.Tests;

public sealed class HostUsageRuleTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private readonly Guid _organization = Guid.NewGuid();
    private readonly Guid _server = Guid.NewGuid();
    private readonly HostUsageRule _rule = new("server.cpu_high", "CPU", metrics => metrics.CpuPct, 90);

    private RuleMatch? Evaluate(int minute, string cpu, Guid? server = null) =>
        _rule.Evaluate(new KellaEvent
        {
            OrganizationId = _organization, ServerId = server ?? _server, Ts = Start.AddMinutes(minute),
            Module = "server", Type = EventTypes.ServerHeartbeat, Attrs = new() { ["cpuPct"] = cpu },
        });

    [Fact]
    public void Fires_only_after_five_minutes_of_covered_averages()
    {
        Assert.Null(Evaluate(0, "1"));
        for (var minute = 1; minute < 5; minute++) Assert.Null(Evaluate(minute, "92"));
        Assert.Null(Evaluate(4, "0"));
        var match = Assert.IsType<RuleMatch>(Evaluate(5, "92"));
        Assert.Equal("92.0", match.Evidence["averagePct"]);
        Assert.Empty(match.Actions);
        Assert.Null(Evaluate(6, "92"));
        for (var minute = 7; minute < 10; minute++) Assert.Null(Evaluate(minute, "30"));
        Assert.True(Assert.IsType<RuleMatch>(Evaluate(10, "30")).IsRecovery);
    }

    [Fact]
    public void Missing_intervals_and_invalid_values_break_coverage()
    {
        Assert.Null(Evaluate(0, "99"));
        Assert.Null(Evaluate(2, "99"));
        Assert.Null(Evaluate(3, "NaN"));
        for (var minute = 4; minute < 9; minute++) Assert.Null(Evaluate(minute, "99"));
        Assert.Null(Evaluate(9, "99", Guid.NewGuid()));
        Assert.NotNull(Evaluate(9, "99"));
    }
}
