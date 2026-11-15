using Kella.Core.Domain;
using Kella.Core.Events;

namespace Kella.Core.Rules;

public sealed class DatabaseRule : IRule
{
    private readonly SlidingWindowCounter _auth = new(TimeSpan.FromMinutes(5), maxHitsPerKey: 10);
    private readonly SlidingWindowCounter _health = new(TimeSpan.FromMinutes(4), maxHitsPerKey: 3);
    public string Code => "database.guard";
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.DatabaseHealth, Events.EventTypes.DatabaseAuthFailed };

    public RuleMatch? Evaluate(KellaEvent evt)
    {
        var name = evt.Attrs.GetValueOrDefault("database", "unknown");
        var key = $"{evt.OrganizationId:N}:{evt.ServerId:N}:{name}";
        if (evt.Type == Events.EventTypes.DatabaseAuthFailed)
        {
            if (!ulong.TryParse(evt.Attrs.GetValueOrDefault("failures"), out var count)) return null;
            for (ulong i = 0; i < Math.Min(count, 10); i++) _auth.Add(key, evt.Ts);
            if (_auth.Count(key, evt.Ts) < 10) return null;
            _auth.Reset(key);
            return Match("auth", $"Repeated authentication failures on {name}", "At least ten authentication failures were observed in a five-minute window.");
        }
        if (evt.Attrs.GetValueOrDefault("status") == "unreachable")
            return _health.Add(key, evt.Ts) >= 3
                ? Match("health", $"Database probe failed on {name}", "Three connection checks failed within four minutes.") : null;
        _health.Reset(key);
        return evt.Attrs.GetValueOrDefault("exposure") == "all-interfaces" &&
            evt.Attrs.GetValueOrDefault("tls") is "off" or "optional"
            ? Match("bind", $"Broad database listener on {name}", "The configured listener binds to all interfaces and transport security is off or optional.") : null;

        RuleMatch Match(string finding, string title, string summary) => new(Code, Severity.Warning, title, summary,
            evt.Attrs, [], IncidentKey: $"{Code}:{evt.AssetId:N}:{name}:{finding}");
    }
}
