using System.Text.RegularExpressions;

namespace Kella.Core.Events;

public static partial class InfrastructureEvents
{
    public static bool Supports(string module) => module is "database" or "container" or "kubernetes";

    public static bool Valid(string type, string? sourceIp, IReadOnlyDictionary<string, string>? attrs)
    {
        if (sourceIp is not null || attrs is null || attrs.Count > 24 || attrs.Any(a =>
            a.Value is null || a.Value.Length is < 1 or > 255 || !SafeValue().IsMatch(a.Value))) return false;
        return type switch
        {
            EventTypes.DatabaseHealth or EventTypes.DatabaseAuthFailed => ValidDatabase(type, attrs),
            EventTypes.DockerSource => attrs.Count == 2 && attrs.GetValueOrDefault("status") is "available" or "limited" or "unavailable" &&
                attrs.GetValueOrDefault("events") is "available" or "limited" or "history-limited",
            EventTypes.ContainerDown or EventTypes.ContainerUp =>
                attrs.Keys.All(k => k is "container" or "state" or "restarts" or "image") &&
                ContainerName().IsMatch(attrs.GetValueOrDefault("container", "")) &&
                attrs.GetValueOrDefault("state") is "running" or "restarting" or "exited" or "paused" or "dead" or "created" or "removing" or "unknown" &&
                (!attrs.ContainsKey("restarts") || uint.TryParse(attrs["restarts"], out _)),
            EventTypes.DockerLifecycle => DockerIdentity(attrs) && attrs.Count == 3 &&
                attrs.GetValueOrDefault("activity") is "start" or "die" or "restart" or "stop" or "pause" or "unpause" or "destroy",
            EventTypes.DockerInventory => DockerIdentity(attrs) && attrs.Keys.All(k =>
                k is "container" or "uid" or "state" or "health" or "restarts" or "image" or "digest" or "ports" or "memoryBytes" or "memoryLimitBytes" or "cpuPct" or
                    "privileged" or "hostNetwork" or "hostPid" or "dockerSocket" or "broadPorts" or "excluded" or "responseEnabled") &&
                attrs.GetValueOrDefault("state") is "unknown" or "running" or "restarting" or "exited" or "paused" or "dead" or "created" or "removing" &&
                attrs.GetValueOrDefault("health") is "healthy" or "unhealthy" or "unconfigured" or "starting",
            EventTypes.DockerScanner => attrs.GetValueOrDefault("engine") == "trivy" && attrs.Keys.All(k => k is "engine" or "status" or "findings" or "digest") &&
                attrs.GetValueOrDefault("status") is "unavailable" or "stale" or "inventory-limited" or "unobserved" or "available" or "limited" or "failed" &&
                (!attrs.ContainsKey("digest") || Digest().IsMatch(attrs["digest"])) && (!attrs.ContainsKey("findings") || uint.TryParse(attrs["findings"], out _)),
            EventTypes.DockerVulnerability => DockerIdentity(attrs) && Digest().IsMatch(attrs.GetValueOrDefault("digest", "")) &&
                attrs.Keys.All(k => k is "container" or "uid" or "digest" or "advisory" or "package" or "installed" or "fixed" or "risk") &&
                attrs.ContainsKey("advisory") && attrs.ContainsKey("package") && attrs.ContainsKey("installed") &&
                attrs.GetValueOrDefault("risk") is "critical" or "high" or "medium" or "low" or "unknown",
            EventTypes.KubernetesSource => Label().IsMatch(attrs.GetValueOrDefault("cluster", "")) &&
                attrs.GetValueOrDefault("status") is "available" or "limited" or "unavailable" &&
                attrs.Keys.All(k => k is "cluster" or "namespace" or "status" or "kind") &&
                (attrs.TryGetValue("namespace", out var ns) ? Label().IsMatch(ns) && attrs.GetValueOrDefault("kind") is null or "watch" :
                    attrs.GetValueOrDefault("kind") == "node"),
            EventTypes.KubernetesInventory => KubernetesIdentity(attrs) && Guid.TryParseExact(attrs.GetValueOrDefault("uid"), "D", out _) &&
                attrs.GetValueOrDefault("kind") is "pod" or "node" or "deployment" or "service" &&
                attrs.Keys.All(k => k is "cluster" or "namespace" or "kind" or "name" or "workload" or "uid" or "ready" or "desired" or
                    "paused" or "owner" or "state" or "restarts" or "node" or "serviceType" or "hostNetwork" or "hostPid" or "privileged" or "excluded" or "responseEnabled"),
            EventTypes.KubernetesWarning => KubernetesIdentity(attrs) && attrs.ContainsKey("namespace") &&
                attrs.Keys.All(k => k is "cluster" or "namespace" or "kind" or "name" or "workload" or "reason" or "count") &&
                attrs.ContainsKey("reason") && uint.TryParse(attrs.GetValueOrDefault("count"), out _),
            EventTypes.DockerRuntime => DockerIdentity(attrs) && attrs.Count == 5 && RuntimeFinding(attrs),
            EventTypes.KubernetesRuntime => KubernetesIdentity(attrs) && attrs.GetValueOrDefault("kind") == "pod" && attrs.Count == 8 && RuntimeFinding(attrs),
            EventTypes.DockerRuntimeStatus or EventTypes.KubernetesRuntimeStatus => attrs.GetValueOrDefault("engine") == "falco" &&
                attrs.GetValueOrDefault("status") is "unavailable" or "source-readable" or "drops-observed" &&
                (type == EventTypes.DockerRuntimeStatus ? attrs.Count == 2 : attrs.Count == 3 && Label().IsMatch(attrs.GetValueOrDefault("cluster", ""))),
            _ => false,
        };
    }

    private static bool RuntimeFinding(IReadOnlyDictionary<string, string> attrs) =>
        attrs.GetValueOrDefault("engine") == "falco" && attrs.ContainsKey("rule") && attrs.GetValueOrDefault("risk") is "warning" or "critical";

    private static bool DockerIdentity(IReadOnlyDictionary<string, string> attrs) =>
        Key().IsMatch(attrs.GetValueOrDefault("container", "")) && DockerId().IsMatch(attrs.GetValueOrDefault("uid", ""));

    private static bool KubernetesIdentity(IReadOnlyDictionary<string, string> attrs)
    {
        var kind = attrs.GetValueOrDefault("kind", "");
        var name = attrs.GetValueOrDefault("name", "");
        if (!Label().IsMatch(attrs.GetValueOrDefault("cluster", "")) || !KubernetesName().IsMatch(name) ||
            kind is not ("pod" or "node" or "deployment" or "service" or "replicaset" or "job" or "statefulset" or "daemonset")) return false;
        if (kind == "node") return !attrs.ContainsKey("namespace") && attrs.GetValueOrDefault("workload") == $"node/{name}";
        var ns = attrs.GetValueOrDefault("namespace", "");
        return Label().IsMatch(ns) && attrs.GetValueOrDefault("workload") == $"{ns}/{kind}/{name}";
    }

    private static bool ValidDatabase(string type, IReadOnlyDictionary<string, string> attrs)
    {
        if (!Key().IsMatch(attrs.GetValueOrDefault("database", "")) ||
            attrs.GetValueOrDefault("engine") is not ("postgresql" or "mysql")) return false;
        if (type == EventTypes.DatabaseAuthFailed)
            return attrs.Count == 3 && ulong.TryParse(attrs.GetValueOrDefault("failures"), out var failures) && failures > 0;
        return attrs.Keys.All(k => k is "database" or "engine" or "status" or "authSource" or "exposure" or "tls" or "connections") &&
            attrs.GetValueOrDefault("status") is "available" or "unreachable" or "needs-configuration" or "limited" &&
            attrs.GetValueOrDefault("authSource") is "unsupported" or "log-unavailable" or "postgresql-log" or
                "mysql-host-cache" or "permission-or-cache-unavailable" &&
            (!attrs.ContainsKey("connections") || uint.TryParse(attrs["connections"], out _)) &&
            (!attrs.ContainsKey("exposure") || attrs["exposure"] is "socket-only" or "specific-interfaces" or "all-interfaces") &&
            (!attrs.ContainsKey("tls") || attrs["tls"] is "off" or "available" or "required" or "optional");
    }

    [GeneratedRegex(@"\A[a-z0-9][a-z0-9_.-]{0,62}\z")]
    public static partial Regex Key();

    [GeneratedRegex(@"\A[a-f0-9]{64}\z")]
    public static partial Regex DockerId();

    [GeneratedRegex(@"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z")]
    public static partial Regex Label();

    [GeneratedRegex(@"\A[a-z0-9](?:[a-z0-9.-]{0,124}[a-z0-9])?\z")]
    public static partial Regex KubernetesName();

    [GeneratedRegex(@"\A[a-z0-9][a-z0-9._:/-]{0,179}@sha256:[a-f0-9]{64}\z")]
    private static partial Regex Digest();

    [GeneratedRegex(@"\A[A-Za-z0-9@.+/_: =,~-]+\z")]
    private static partial Regex SafeValue();

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\z")]
    private static partial Regex ContainerName();
}
