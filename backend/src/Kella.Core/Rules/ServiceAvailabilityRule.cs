using System.Text.RegularExpressions;
using Kella.Core.Domain;
using Kella.Core.Events;

namespace Kella.Core.Rules;

public sealed partial class ServiceAvailabilityRule : IRule
{
    public string Code => Events.EventTypes.ServiceDown;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string>
        { Events.EventTypes.ServiceDown, Events.EventTypes.ServiceUp };

    public RuleMatch? Evaluate(KellaEvent evt)
    {
        if (!EventTypes.Contains(evt.Type) || !evt.Attrs.TryGetValue("service", out var service) ||
            !UnitName().IsMatch(service)) return null;
        var recovered = evt.Type == Events.EventTypes.ServiceUp;
        return new RuleMatch(Code, recovered ? Severity.Info : Severity.Critical,
            recovered ? $"{service} recovered" : $"{service} is down",
            recovered ? $"The agent confirmed that {service} is active." : $"The agent confirmed that {service} was down for at least one minute.",
            new Dictionary<string, string> { ["service"] = service }, [], recovered, $"{Code}:{service}");
    }

    [GeneratedRegex(@"\A[A-Za-z0-9_][A-Za-z0-9_.@-]{0,116}\.service\z", RegexOptions.CultureInvariant)]
    private static partial Regex UnitName();
}
