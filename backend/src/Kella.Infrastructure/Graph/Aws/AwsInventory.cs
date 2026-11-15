namespace Kella.Infrastructure.Graph.Aws;

/// <summary>Read-only AWS inventory used by the Risk Map (docs/GRAPH-ROADMAP.md G4.4).</summary>
public sealed record AwsConnection(string RoleArn, string ExternalId, IReadOnlyList<string> Regions);

public sealed record AwsIngress(string Protocol, int? FromPort, int? ToPort, IReadOnlyList<string> Sources);

public sealed record AwsInstance(string InstanceId, string Region, string State, string? Name, string? PrivateIp, string? PublicIp,
    IReadOnlyList<string> SecurityGroupIds, string? InstanceProfileArn);

public sealed record AwsSecurityGroup(string GroupId, string Region, string Name, IReadOnlyList<AwsIngress> Ingress);

public sealed record AwsLoadBalancer(string Arn, string Region, string Name, string Scheme, string? DnsName,
    IReadOnlyList<string> SecurityGroupIds, IReadOnlyList<string> TargetInstanceIds);

public sealed record AwsElasticIp(string PublicIp, string? InstanceId, string Region);

public sealed record AwsRole(string Arn, string Name, IReadOnlyList<string> InstanceProfileArns, IReadOnlyList<string> Policies, bool Broad);

public sealed record AwsCall(string Service, string Operation, string Region, bool Ok, int Items, string? Error);

public sealed record AwsInventory(IReadOnlyList<string> Regions, DateTimeOffset CollectedAt, IReadOnlyList<AwsInstance> Instances,
    IReadOnlyList<AwsSecurityGroup> SecurityGroups, IReadOnlyList<AwsLoadBalancer> LoadBalancers, IReadOnlyList<AwsElasticIp> ElasticIps,
    IReadOnlyList<AwsRole> Roles);

public sealed record AwsStatus(DateTimeOffset? LastAttemptAt, DateTimeOffset? LastSuccessAt, string State, string? Error, int Instances,
    int SecurityGroups, int LoadBalancers, int Roles)
{
    public bool Stale => State != "ok";
}

public sealed class AwsCollectionException(string state, string message, Exception? inner = null) : Exception(message, inner)
{
    /// <summary>"throttled", "denied" or "error".</summary>
    public string State { get; } = state;
}

/// <summary>Collects AWS inventory. Implementations may only call Describe*, List* and Get* operations.</summary>
public interface IAwsInventorySource
{
    Task<AwsInventory> CollectAsync(AwsConnection connection, Action<AwsCall> audit, CancellationToken ct);
}
