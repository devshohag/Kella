using System.Globalization;
using Kella.Core.Domain;

namespace Kella.Core.Rules;

/// <summary>
/// mail.local_outbound_spike: messages submitted locally through Postfix pickup
/// (sendmail(1), PHP mail()) by one Unix uid within 10 minutes (SPEC §9).
/// Local submissions carry no SASL login, so the outbound spike rule cannot see
/// them and a sender hold could not contain them; this rule alerts only.
/// </summary>
public sealed class MailLocalSubmissionSpikeRule(int threshold = 100, TimeSpan? window = null) : IRule
{
    public const string RuleCode = "mail.local_outbound_spike";
    private readonly TimeSpan _window = window ?? TimeSpan.FromMinutes(10);
    private readonly int _threshold = Math.Max(1, threshold);
    private readonly SlidingWindowCounter _counter = new(window ?? TimeSpan.FromMinutes(10));

    public string Code => RuleCode;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.MailMessageQueued };

    public RuleMatch? Evaluate(KellaEvent evt)
    {
        if (evt.Attrs.GetValueOrDefault("origin") != "local" ||
            !int.TryParse(evt.Attrs.GetValueOrDefault("uid"), NumberStyles.None, CultureInfo.InvariantCulture, out var uid))
            return null;
        var scope = evt.WorkspaceId is null && evt.TenantId is null
            ? $"{evt.ServerId}" : $"{evt.ServerId}:{evt.WorkspaceId:N}:{evt.TenantId:N}";
        var key = $"{evt.OrganizationId}:{scope}:{uid}";
        var count = _counter.Add(key, evt.Ts);
        if (count <= _threshold) return null;
        _counter.Reset(key);

        var sender = evt.Attrs.GetValueOrDefault("sender") ?? "";
        var minutes = ((int)_window.TotalMinutes).ToString(CultureInfo.InvariantCulture);
        var evidence = new Dictionary<string, string>
        {
            ["uid"] = uid.ToString(CultureInfo.InvariantCulture),
            ["sender"] = sender,
            ["queuedCount"] = count.ToString(CultureInfo.InvariantCulture),
            ["windowMinutes"] = minutes,
            ["origin"] = "local",
        };
        return new RuleMatch(Code, Severity.Critical, $"Local outbound email spike from uid {uid}",
            $"{count} messages were submitted locally by uid {uid} in {minutes} minutes (threshold {_threshold}). " +
            "Local submissions such as PHP mail() cannot be held by sender; find the script or account behind this uid " +
            "and stop it, then review the queue.", evidence, []);
    }
}
