using System.Globalization;
using Kella.Core.Domain;

namespace Kella.Core.Rules;

public sealed class MailQueueGrowthRule : IRule
{
    public const string RuleCode = "mail.queue_growth";
    public string Code => RuleCode;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.MailQueueSize };

    public RuleMatch? Evaluate(KellaEvent evt) => Evaluate(evt, null);

    public RuleMatch? Evaluate(KellaEvent evt, int? previous)
    {
        if (Count(evt) is not { } deferred) return null;
        var grew = previous is > 0 && deferred > previous.Value * 4L;
        var evidence = new Dictionary<string, string> { ["deferred"] = deferred.ToString(CultureInfo.InvariantCulture) };
        if (previous.HasValue) evidence["deferredOneHourAgo"] = previous.Value.ToString(CultureInfo.InvariantCulture);
        if (deferred <= 5000 && !grew)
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
