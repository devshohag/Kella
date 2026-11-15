using System.Globalization;
using System.Net;
using Kella.Core.Actions;
using Kella.Core.Domain;

namespace Kella.Core.Rules;

public sealed class SipBruteForceRule(int threshold, int windowMinutes) : IRule
{
    private readonly SlidingWindowCounter _failures = new(TimeSpan.FromMinutes(windowMinutes));
    public const string RuleCode = "voice.sip_bruteforce";
    public string Code => RuleCode;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.VoiceSipAuthFailed };

    public RuleMatch? Evaluate(KellaEvent evt)
    {
        if (!IPAddress.TryParse(evt.SourceIp, out var address)) return null;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        var key = $"{evt.OrganizationId:N}:{evt.ServerId:N}:{evt.AssetId:N}:{evt.WorkspaceId:N}:{evt.TenantId:N}:{address}";
        var count = _failures.Add(key, evt.Ts);
        if (count < threshold) return null;
        _failures.Reset(key);
        var evidence = new Dictionary<string, string>
        {
            ["sourceIp"] = address.ToString(), ["failures"] = count.ToString(CultureInfo.InvariantCulture),
            ["windowMinutes"] = windowMinutes.ToString(CultureInfo.InvariantCulture),
            ["trunk"] = evt.Attrs.GetValueOrDefault("trunk") ?? "unmapped"
        };
        SuggestedAction[] actions = evt.AssetId.HasValue
            ? [new(ActionKinds.BlockIp, new Dictionary<string, string> { ["ip"] = address.ToString(), ["ttlSec"] = "86400" },
                ActionMode.Approval, $"Block {address} on this server for 24 hours")]
            : [];
        return new RuleMatch(Code, Severity.Warning, "Repeated SIP authentication failures",
            $"{count} failures in {windowMinutes} minutes. IP blocking applies to the server and can affect shared networks.",
            evidence, actions, IncidentKey: $"{Code}:{evt.AssetId:N}:{address}");
    }
}

public sealed class TollFraudRule : IRule
{
    public const string RuleCode = "voice.toll_fraud";
    public string Code => RuleCode;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.VoiceCallStarted };

    public RuleMatch? Evaluate(KellaEvent evt) => null;

    public RuleMatch? Evaluate(KellaEvent evt, string destination, int count, double? baseline, bool highRisk)
    {
        if (evt.AssetId is null || (!highRisk && (baseline is not > 0 || count < 5 || count <= baseline.Value * 10)))
            return null;
        var trunk = evt.Attrs["trunk"];
        return new RuleMatch(Code, Severity.Critical, $"Unusual outbound calls on {trunk}",
            highRisk ? "An outbound call matched a configured high-risk destination prefix."
                : "Outbound volume for this destination exceeded ten times the same-hour baseline.",
            new Dictionary<string, string>
            {
                ["trunk"] = trunk, ["destination"] = destination,
                ["outboundCalls"] = count.ToString(CultureInfo.InvariantCulture),
                ["baselineP95"] = baseline?.ToString(CultureInfo.InvariantCulture) ?? "unavailable",
                ["highRiskPrefix"] = highRisk ? "yes" : "no"
            }, [], IncidentKey: $"{Code}:{evt.AssetId:N}");
    }
}
