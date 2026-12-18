using System.Text.RegularExpressions;
using Kella.Core.Domain;
using Kella.Core.Events;

namespace Kella.Core.Rules;

/// <summary>Phase E: a systemd unit entered failed state (agent auto-discovery).</summary>
public sealed partial class ServiceFailedRule : IRule
{
    public string Code => "service.failed";
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string>
        { Events.EventTypes.ServiceFailed, Events.EventTypes.ServiceRecovered };

    public RuleMatch? Evaluate(KellaEvent evt)
    {
        if (!EventTypes.Contains(evt.Type) || !evt.Attrs.TryGetValue("service", out var service) ||
            !UnitName().IsMatch(service)) return null;
        var recovered = evt.Type == Events.EventTypes.ServiceRecovered;
        return new RuleMatch(Code, recovered ? Severity.Info : Severity.Critical,
            recovered ? $"{service} recovered" : $"Service failed: {service}",
            recovered
                ? $"The agent confirmed {service} is no longer in failed state."
                : $"systemd reports {service} in failed state. Check: systemctl status {service}",
            new Dictionary<string, string> { ["service"] = service }, [], recovered, $"{Code}:{service}");
    }

    [GeneratedRegex(@"\A[A-Za-z0-9_][A-Za-z0-9_.@-]{0,116}\.(service|socket|timer|mount|path)\z", RegexOptions.CultureInvariant)]
    private static partial Regex UnitName();
}

/// <summary>Phase E: a Docker container that was running exited / restart-loops.</summary>
public sealed partial class ContainerDownRule : IRule
{
    public string Code => "container.down";
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string>
        { Events.EventTypes.ContainerDown, Events.EventTypes.ContainerUp };

    public RuleMatch? Evaluate(KellaEvent evt)
    {
        if (!EventTypes.Contains(evt.Type) || !evt.Attrs.TryGetValue("container", out var container) ||
            !ContainerName().IsMatch(container)) return null;
        var recovered = evt.Type == Events.EventTypes.ContainerUp;
        var state = evt.Attrs.GetValueOrDefault("state", "exited");
        var restarts = evt.Attrs.GetValueOrDefault("restarts", "0");
        return new RuleMatch(Code, recovered ? Severity.Info : Severity.Critical,
            recovered ? $"Container recovered: {container}" : $"Container down: {container}",
            recovered
                ? $"Container {container} is running again."
                : $"Container {container} is {state} (restarts: {restarts}). Check: docker logs {container}",
            new Dictionary<string, string> { ["container"] = container, ["state"] = state, ["restarts"] = restarts },
            [], recovered, $"{Code}:{container}");
    }

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ContainerName();
}
