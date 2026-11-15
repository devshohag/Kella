using Kella.Core.Domain;

namespace Kella.Core.Rules;

/// <summary>
/// Rules evaluated over the Risk Map graph by the graph maintenance job rather than per event
/// (docs/GRAPH-ROADMAP.md G2.4, G2.6). They are registered so the existing per-scope rule policy
/// can disable them; they never suggest actions.
/// </summary>
public sealed class GraphRule(string code) : IRule
{
    public const string Campaign = "graph.campaign";
    public const string SipExposedUnderAttack = "graph.sip_exposed_under_attack";
    public const string SharedIpMailboxAttack = "graph.shared_ip_mailbox_attack";
    public const string CloudOpenSensitivePort = "graph.cloud_open_sensitive_port";
    public const string CloudLoadBalancerVulnerable = "graph.cloud_lb_vulnerable";
    public const string CloudBroadIamRole = "graph.cloud_broad_iam";
    public static readonly string[] Codes = [Campaign, SipExposedUnderAttack, SharedIpMailboxAttack,
        CloudOpenSensitivePort, CloudLoadBalancerVulnerable, CloudBroadIamRole];

    public string Code => code;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string>();
    public RuleMatch? Evaluate(KellaEvent evt) => null;
}
