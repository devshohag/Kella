using Kella.Core.Domain;
using Kella.Core.Events;

namespace Kella.Core.Rules;

public sealed class MailFilterHealthRule : IRule
{
    public string Code => "mail.filter_unavailable";
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.MailFilterHealth };
    public RuleMatch? Evaluate(KellaEvent evt)
    {
        if (!MailFilterEvents.Valid(evt.Type, evt.Attrs)) return null;
        var recovered = evt.Attrs["status"] == "available";
        return new RuleMatch(Code, recovered ? Severity.Info : Severity.Critical,
            recovered ? "Mail filter recovered" : "Mail filtering needs attention",
            $"The mail filter adapter reported {evt.Attrs["status"]}.",
            new Dictionary<string, string>(evt.Attrs), [], recovered, $"{Code}:{evt.Attrs["adapter"]}");
    }
}

public sealed class MailFilterVolumeRule(int threshold = 100) : IRule
{
    private readonly SlidingWindowCounter _counter = new(TimeSpan.FromMinutes(10));
    public string Code => "mail.filter_volume";
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.MailFilterVerdict };
    public RuleMatch? Evaluate(KellaEvent evt)
    {
        if (!MailFilterEvents.Valid(evt.Type, evt.Attrs) || evt.Attrs["state"] is "released" or "deleted" ||
            evt.Attrs["category"] == "clean") return null;
        var key = $"{evt.OrganizationId}:{evt.ServerId}:{evt.WorkspaceId}:{evt.TenantId}:{evt.Attrs["adapter"]}";
        var count = _counter.Add(key, evt.Ts);
        if (count < threshold) return null;
        _counter.Reset(key);
        return new RuleMatch(Code, Severity.Warning, "Unusual volume of filtered mail",
            $"{count} suspicious message observations in ten minutes. Review the mail security report.",
            new Dictionary<string, string> { ["count"] = count.ToString(), ["adapter"] = evt.Attrs["adapter"] }, []);
    }
}
