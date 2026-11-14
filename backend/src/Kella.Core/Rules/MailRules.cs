using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;

namespace Kella.Core.Rules;

/// <summary>Shared defaults for Mail Guard actions (SPEC §8.5, §9).</summary>
public static class MailDefaults
{
    /// <summary>A held sender is released automatically after four hours unless an operator releases sooner.</summary>
    public const int HoldTtlSeconds = 4 * 60 * 60;
}
/// <summary>
/// mail.outbound_spike: messages queued by one sender / 10 min vs baseline (SPEC §9).
/// Default threshold: > 20x baseline and > 100 messages within 10 minutes.
/// Action: auto hold_sender; approval: reset password.
/// </summary>
public sealed class MailOutboundSpikeRule : IRule
{
    private readonly SlidingWindowCounter _counter;
    private readonly int _minSpikeCount;
    private readonly int _holdTtlSeconds;
    private readonly IBaselineProvider? _baselines;

    public MailOutboundSpikeRule(TimeSpan? window = null, int minSpikeCount = 100, IBaselineProvider? baselines = null,
        int holdTtlSeconds = MailDefaults.HoldTtlSeconds)
    {
        _counter = new SlidingWindowCounter(window ?? TimeSpan.FromMinutes(10));
        _minSpikeCount = minSpikeCount;
        _holdTtlSeconds = holdTtlSeconds;
        _baselines = baselines;
    }

    public string Code => "mail.outbound_spike";
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.MailMessageQueued };

    public RuleMatch? Evaluate(KellaEvent evt)
    {
        if (!evt.Attrs.TryGetValue("authenticated", out var auth) || !string.Equals(auth, "true", StringComparison.OrdinalIgnoreCase))
            return null;

        string sender;
        if (evt.Attrs.TryGetValue("sasl_username", out var saslUser) && !string.IsNullOrWhiteSpace(saslUser))
        {
            sender = saslUser.Trim();
        }
        else if (evt.Attrs.TryGetValue("sender", out var envSender) && !string.IsNullOrWhiteSpace(envSender))
        {
            sender = envSender.Trim();
        }
        else
        {
            return null;
        }

        var senderLower = sender.ToLowerInvariant();
        var key = BaselineIdentity(evt.ServerId, evt.WorkspaceId, evt.TenantId, senderLower);
        var windowKey = $"{evt.OrganizationId}:{key}";
        var count = _counter.Add(windowKey, evt.Ts);

        // Check against baselines if 24h data exist (SPEC §9)
        // hour of week in UTC: 0 = Monday 00:00 ... 167 = Sunday 23:00
        var utc = evt.Ts.UtcDateTime;
        int dayIndex = ((int)utc.DayOfWeek + 6) % 7; // Monday=0 ... Sunday=6
        int hourOfWeek = (dayIndex * 24) + utc.Hour;

        var p95 = _baselines?.GetP95(evt.OrganizationId, "mailbox", key, hourOfWeek);

        bool isSpike;
        if (p95.HasValue && p95.Value > 0)
        {
            // SPEC §9: > 20x and > 100 msgs vs its own p95
            isSpike = count > _minSpikeCount && count > (p95.Value * 20);
        }
        else
        {
            // Fixed threshold before 24h of data exist
            isSpike = count > _minSpikeCount;
        }

        if (!isSpike)
            return null;

        _counter.Reset(windowKey);

        var evidence = new Dictionary<string, string>
        {
            ["sender"] = sender,
            ["queuedCount"] = count.ToString(),
            ["windowMinutes"] = "10",
        };
        if (p95.HasValue) evidence["baselineP95"] = p95.Value.ToString("F1");

        return new RuleMatch(
            Code,
            Severity.Critical,
            $"Outbound email spike from {sender}",
            $"{count} messages queued by {sender} in 10 minutes (exceeds threshold of {_minSpikeCount}).",
            evidence,
            [
                new SuggestedAction(
                    ActionKinds.HoldSender,
                    new Dictionary<string, string>
                    {
                        ["sender"] = sender,
                        ["ttlSec"] = _holdTtlSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    },
                    ActionMode.Auto,
                    $"Hold messages from {sender} (auto-release after {_holdTtlSeconds / 3600}h)")
            ]);
    }

    public static string BaselineIdentity(Guid server, Guid? workspace, Guid? tenant, string sender) =>
        workspace is null && tenant is null ? $"{server}:{sender}" : $"{server}:{workspace:N}:{tenant:N}:{sender}";
}
public sealed class MailAccountTakeoverRule(int holdTtlSeconds = MailDefaults.HoldTtlSeconds) : IRule
{
    public const string RuleCode = "mail.account_takeover";
    public const string SpikeRule = "mail.outbound_spike";
    public string Code => RuleCode;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.MailMessageQueued };

    public RuleMatch? Evaluate(KellaEvent evt) => null;

    public RuleMatch Evaluate(string mailbox, string authRule, DateTimeOffset authAt, RuleMatch spike) =>
        new(Code, Severity.Critical, $"Account takeover detected for {mailbox}",
            $"{authRule} preceded an outbound email spike for {mailbox} within two hours.",
            new Dictionary<string, string>(spike.Evidence)
            {
                ["mailbox"] = mailbox, ["priorRule"] = authRule, ["priorFindingAt"] = authAt.ToString("O")
            },
            [new SuggestedAction(ActionKinds.HoldSender, new Dictionary<string, string>
            {
                ["sender"] = mailbox,
                ["ttlSec"] = holdTtlSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture)
            }, ActionMode.Auto, $"Hold messages from {mailbox} (auto-release after {holdTtlSeconds / 3600}h)")]);
}
