using System.Globalization;
using System.Net;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;

namespace Kella.Core.Rules;

public sealed class WindowsRdpRule : IRule
{
    public const string RuleCode = "windows.rdp_bruteforce";
    private readonly SlidingWindowCounter _failures = new(TimeSpan.FromMinutes(5));
    public string Code => RuleCode;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.WindowsRdpFailed };

    public RuleMatch? Evaluate(KellaEvent evt)
    {
        if (!IPAddress.TryParse(evt.SourceIp, out var address)) return null;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) return null;
        var ip = address.ToString();
        var key = $"{evt.OrganizationId:N}:{evt.ServerId:N}:{ip}";
        var count = _failures.Add(key, evt.Ts);
        if (count < 8) return null;
        _failures.Reset(key);
        return new RuleMatch(Code, Severity.Warning, "Repeated Remote Desktop login failures",
            "Eight remote interactive logon failures came from one IP within five minutes.",
            new Dictionary<string, string> { ["sourceIp"] = ip, ["failures"] = count.ToString(CultureInfo.InvariantCulture) },
            [new(ActionKinds.BlockIp, new Dictionary<string, string> { ["ip"] = ip, ["ttlSec"] = "900", ["scope"] = "windows-rdp" }, ActionMode.Approval,
                $"Block inbound RDP from {ip} for 15 minutes")], IncidentKey: $"{Code}:{ip}");
    }
}

public sealed class WindowsActivityRule : IRule
{
    public const string RuleCode = "windows.security_activity";
    public string Code => RuleCode;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.WindowsActivity };

    public RuleMatch? Evaluate(KellaEvent evt)
    {
        var signal = evt.Attrs.GetValueOrDefault("signal");
        var title = signal switch
        {
            "local-admin-member-added" => "A member was added to Windows Administrators",
            "service-user-writable-path" => "Windows service installed from a user-writable path",
            "elevated-user-writable-process" => "Elevated Windows process started from a user-writable path",
            _ => null,
        };
        if (title is null) return null;
        return new RuleMatch(Code, Severity.Warning, title, "Review this event against expected administration.",
            evt.Attrs, [], IncidentKey: $"{Code}:{signal}");
    }
}

public sealed class WindowsDefenderRule : IRule
{
    public const string RuleCode = "windows.defender";
    public string Code => RuleCode;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.WindowsMalware };

    public RuleMatch? Evaluate(KellaEvent evt)
    {
        var title = evt.Attrs.GetValueOrDefault("status") switch
        {
            "detected" => "Microsoft Defender detected a threat",
            "action-failed" => "Microsoft Defender could not complete a threat action",
            "restore-failed" => "Microsoft Defender could not restore a quarantined item",
            _ => null,
        };
        if (title is null) return null;
        var threat = evt.Attrs.GetValueOrDefault("threatId", "unidentified");
        return new RuleMatch(Code, Severity.Warning, title, "Microsoft Defender recorded this result locally.",
            evt.Attrs, [], IncidentKey: $"{Code}:{threat}");
    }
}
