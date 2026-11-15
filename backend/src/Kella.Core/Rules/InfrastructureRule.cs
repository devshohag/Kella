using Kella.Core.Domain;
using Kella.Core.Events;

namespace Kella.Core.Rules;

public sealed class InfrastructureRule : IRule
{
    public const string RuleCode = "infrastructure.guard";
    public string Code => RuleCode;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string>
    {
        Events.EventTypes.DockerInventory, Events.EventTypes.KubernetesInventory, Events.EventTypes.DockerVulnerability,
        Events.EventTypes.DockerRuntime, Events.EventTypes.KubernetesRuntime, Events.EventTypes.KubernetesWarning,
    };

    public RuleMatch? Evaluate(KellaEvent evt)
    {
        var target = evt.Attrs.GetValueOrDefault("container") ?? evt.Attrs.GetValueOrDefault("workload");
        if (target is null) return null;
        var risk = evt.Attrs.GetValueOrDefault("risk");
        var severity = risk == "critical" ? Severity.Critical : Severity.Warning;
        return evt.Type switch
        {
            Events.EventTypes.DockerVulnerability when risk is "high" or "critical" => Match(
                $"{evt.Attrs["advisory"]} in {evt.Attrs["package"]}", "Review the affected package and use the reported fix version when available.",
                $"advisory:{evt.Attrs["advisory"]}:{evt.Attrs["package"]}"),
            Events.EventTypes.DockerRuntime or Events.EventTypes.KubernetesRuntime => Match(
                evt.Attrs["rule"], "Falco reported a runtime rule match for this target. Review the workload and local detector evidence.",
                $"runtime:{evt.Attrs["rule"]}"),
            Events.EventTypes.KubernetesWarning when evt.Attrs.GetValueOrDefault("reason") is "BackOff" or "FailedScheduling" or "FailedMount" => Match(
                $"Kubernetes {evt.Attrs["reason"]}", "Review workload health and the named Kubernetes event reason.", evt.Attrs["reason"]),
            Events.EventTypes.DockerInventory or Events.EventTypes.KubernetesInventory => ConfigurationMatch(),
            _ => null,
        };

        RuleMatch? ConfigurationMatch()
        {
            if (evt.Attrs.GetValueOrDefault("excluded") == "true") return null;
            var problems = new List<string>();
            if (IsTrue("privileged")) problems.Add("privileged container");
            if (IsTrue("hostNetwork")) problems.Add("host network");
            if (IsTrue("hostPid")) problems.Add("host PID namespace");
            if (IsTrue("dockerSocket")) problems.Add("Docker socket mount");
            if (IsTrue("broadPorts")) problems.Add("port published on all interfaces");
            if (evt.Attrs.GetValueOrDefault("serviceType") is "NodePort" or "LoadBalancer") problems.Add("externally published Service type");
            if (problems.Count == 0) return null;
            return Match($"Review configuration of {target}",
                $"Observed {string.Join(", ", problems)}. Verify the requirement and remove unneeded privileges or exposure.", "configuration");
        }

        bool IsTrue(string key) => evt.Attrs.GetValueOrDefault(key) == "true";
        RuleMatch Match(string title, string summary, string reason)
        {
            var identity = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes($"{target}:{reason}")))[..24];
            return new(Code, severity, title, summary, evt.Attrs, [], IncidentKey: $"{Code}:{identity}");
        }
    }
}
