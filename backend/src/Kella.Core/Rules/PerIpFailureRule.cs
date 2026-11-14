using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;

namespace Kella.Core.Rules;

/// <summary>
/// Base for "N failures from one IP within a window → block the IP" rules (SPEC §9).
/// Fires once when the threshold is crossed, then resets that IP's counter.
/// </summary>
public abstract class PerIpFailureRule(int threshold, TimeSpan window, TimeSpan blockFor) : IRule
{
    private readonly SlidingWindowCounter _counter = new(window);

    public abstract string Code { get; }
    public abstract IReadOnlySet<string> EventTypes { get; }
    protected abstract string Describe(KellaEvent evt, int count);

    public int Threshold => threshold;

    public RuleMatch? Evaluate(KellaEvent evt) => Evaluate(evt, threshold, window, blockFor);

    protected RuleMatch? Evaluate(KellaEvent evt, int threshold, TimeSpan window, TimeSpan blockFor)
    {
        if (string.IsNullOrEmpty(evt.SourceIp)) return null;

        var key = $"{evt.OrganizationId}:{evt.ServerId}:{threshold}:{window.Ticks}:{blockFor.Ticks}:{evt.SourceIp}";
        var count = _counter.Add(key, evt.Ts, window);
        if (count < threshold) return null;

        _counter.Reset(key);
        var evidence = new Dictionary<string, string>
        {
            ["sourceIp"] = evt.SourceIp,
            ["failures"] = count.ToString(),
            ["windowMinutes"] = ((int)window.TotalMinutes).ToString(),
        };
        if (evt.Attrs.TryGetValue("user", out var user)) evidence["lastUser"] = user;

        return new RuleMatch(
            Code,
            Severity.Warning,
            Describe(evt, count),
            $"{count} failed logins from {evt.SourceIp} in {(int)window.TotalMinutes} minutes.",
            evidence,
            [
                new SuggestedAction(
                    ActionKinds.BlockIp,
                    new Dictionary<string, string> { ["ip"] = evt.SourceIp, ["ttlSec"] = ((int)blockFor.TotalSeconds).ToString() },
                    ActionMode.Auto,
                    blockFor.TotalHours >= 1
                        ? $"Block {evt.SourceIp} for {blockFor.TotalHours:0.##} hours"
                        : $"Block {evt.SourceIp} for {(int)blockFor.TotalSeconds} seconds"),
            ]);
    }
}

public sealed class SshBruteForceRule() : PerIpFailureRule(10, TimeSpan.FromMinutes(10), TimeSpan.FromHours(24))
{
    public const string RuleCode = "ssh.bruteforce";
    public override string Code => RuleCode;
    public override IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.SshAuthFailed };
    protected override string Describe(KellaEvent evt, int count) => $"SSH password guessing from {evt.SourceIp}";

    public RuleMatch? Evaluate(KellaEvent evt, SshRuleParameters parameters) =>
        Evaluate(evt, parameters.FailureThreshold, TimeSpan.FromMinutes(parameters.WindowMinutes),
            TimeSpan.FromSeconds(parameters.BlockTtlSeconds));
}

public sealed record SshRuleParameters(int FailureThreshold, int WindowMinutes, int BlockTtlSeconds)
{
    public static SshRuleParameters Default { get; } = new(10, 10, 86_400);

    public bool IsValid() => FailureThreshold is >= 1 and <= 4096 && WindowMinutes is >= 1 and <= 120 &&
        BlockTtlSeconds is >= 1 and <= 86_400;
}

public sealed class MailBruteForceIpRule() : PerIpFailureRule(10, TimeSpan.FromMinutes(10), TimeSpan.FromHours(24))
{
    public override string Code => "mail.bruteforce_ip";
    public override IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.MailAuthFailed };
    protected override string Describe(KellaEvent evt, int count) => $"Mail password guessing from {evt.SourceIp}";
}
