using System.Globalization;
using Kella.Core.Domain;

namespace Kella.Core.Rules;

/// <summary>
/// mail.queue_growth: deferred queue above an absolute size, or growing more than
/// <c>growthFactor</c> times in an hour once it holds at least <c>growthFloor</c> messages
/// (SPEC §9). The floor keeps small queues (1 → 5) from raising alerts.
/// </summary>
public sealed class MailQueueGrowthRule(int absoluteThreshold = 5000, double growthFactor = 4, int growthFloor = 100) : IRule
{
    public const string RuleCode = "mail.queue_growth";
    private readonly int _absoluteThreshold = Math.Max(1, absoluteThreshold);
    private readonly double _growthFactor = growthFactor >= 1.5 ? growthFactor : 4;
    private readonly int _growthFloor = Math.Max(1, growthFloor);
    public string Code => RuleCode;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.MailQueueSize };

    public RuleMatch? Evaluate(KellaEvent evt) => Evaluate(evt, null);

    public RuleMatch? Evaluate(KellaEvent evt, int? previous)
    {
        if (Count(evt) is not { } deferred) return null;
        var grew = previous is > 0 && deferred >= _growthFloor && deferred > previous.Value * _growthFactor;
        var evidence = new Dictionary<string, string> { ["deferred"] = deferred.ToString(CultureInfo.InvariantCulture) };
        if (previous.HasValue) evidence["deferredOneHourAgo"] = previous.Value.ToString(CultureInfo.InvariantCulture);
        if (deferred <= _absoluteThreshold && !grew)
        {
            return new RuleMatch(Code, Severity.Info, "Deferred mail queue recovered",
                $"The deferred queue is within thresholds at {deferred} messages.", evidence, [],
                IsRecovery: true, IncidentKey: Code);
        }
        return new RuleMatch(Code, Severity.Warning, "Deferred mail queue growing",
            grew ? $"The deferred queue grew from {previous} to {deferred} messages in about an hour."
                : $"The deferred queue contains {deferred} messages.", evidence, [], IncidentKey: Code);
    }

    public static int? Count(KellaEvent evt) =>
        int.TryParse(evt.Attrs.GetValueOrDefault("deferred"), NumberStyles.None, CultureInfo.InvariantCulture, out var count)
        && count >= 0 ? count : null;
}
