using System.Globalization;
using Kella.Core.Domain;
using Kella.Core.Events;

namespace Kella.Core.Rules;

public sealed class HostUsageRule(
    string code, string resource, Func<HostMetrics, double?> select, double threshold) : IRule
{
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan MaxGap = TimeSpan.FromSeconds(90);
    private const int MaxServers = 10_000;
    private const int MaxSamples = 301;
    private readonly Dictionary<(Guid Organization, Guid Server), Queue<(DateTimeOffset Time, double Value)>> _samples = [];

    public string Code => code;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.ServerHeartbeat };

    public static bool IsHostUsage(string ruleCode) => ruleCode is "server.cpu_high" or "server.mem_high" or "server.disk_high";

    public RuleMatch? Evaluate(KellaEvent evt)
    {
        var key = (evt.OrganizationId, evt.ServerId);
        if (!_samples.TryGetValue(key, out var samples))
        {
            if (_samples.Count >= MaxServers)
                _samples.Remove(_samples.MinBy(entry => entry.Value.Last().Time).Key);
            samples = new();
            _samples.Add(key, samples);
        }
        if (samples.Count > 0 && evt.Ts <= samples.Last().Time) return null;
        if (select(HostMetrics.FromHeartbeat(evt)) is not double value)
        {
            _samples.Remove(key);
            return null;
        }
        if (samples.Count > 0 && evt.Ts - samples.Last().Time > MaxGap) samples.Clear();

        // Keep the sample at or immediately before the window boundary.
        var cutoff = evt.Ts - Window;
        while (samples.Count > 1 && samples.ElementAt(1).Time <= cutoff) samples.Dequeue();
        if (samples.Count == MaxSamples) samples.Dequeue();
        samples.Enqueue((evt.Ts, value));
        if (samples.Peek().Time > cutoff) return null;

        // Heartbeat values are interval averages ending at each event timestamp.
        var weighted = 0d;
        var previous = cutoff;
        foreach (var sample in samples.Skip(1))
        {
            weighted += sample.Value * (sample.Time - previous).TotalSeconds;
            previous = sample.Time;
        }
        var average = weighted / Window.TotalSeconds;
        var recovered = average < threshold;
        if (recovered)
            return new RuleMatch(code, Severity.Info, $"{resource} usage recovered",
                FormattableString.Invariant($"{resource} averaged {average:0.0}% over five minutes."), new Dictionary<string, string>(), [], IsRecovery: true);
        samples.Clear();
        samples.Enqueue((evt.Ts, value));
        return new RuleMatch(
            code, Severity.Warning, $"High {resource} usage",
            FormattableString.Invariant($"{resource} averaged {average:0.0}% over five minutes."),
            new Dictionary<string, string>
            {
                ["averagePct"] = average.ToString("0.0", CultureInfo.InvariantCulture),
                ["thresholdPct"] = threshold.ToString(CultureInfo.InvariantCulture),
                ["windowMinutes"] = "5",
            }, []);
    }
}
