using System.Net;
using System.Text.Json;
using Amazon;
using Amazon.EC2;
using Amazon.EC2.Model;
using Amazon.ElasticLoadBalancingV2;
using Amazon.ElasticLoadBalancingV2.Model;
using Amazon.IdentityManagement;
using Amazon.IdentityManagement.Model;
using Amazon.Runtime;
using Amazon.SecurityToken;
using Amazon.SecurityToken.Model;
using Ec2Instance = Amazon.EC2.Model.Instance;
using Ec2SecurityGroup = Amazon.EC2.Model.SecurityGroup;

namespace Kella.Infrastructure.Graph.Aws;

/// <summary>
/// Collects AWS inventory with the official SDK. Kella's own deployment credentials (environment or
/// instance role, never stored in the database) assume the customer's read-only role with a per-organization
/// external ID. Only the operations in <see cref="Operations"/> are called; all are Describe/List/Get.
/// </summary>
public sealed class AwsSdkInventorySource : IAwsInventorySource
{
    public static readonly string[] Operations =
    [
        "sts:AssumeRole", "ec2:DescribeInstances", "ec2:DescribeSecurityGroups", "ec2:DescribeAddresses",
        "elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth", "iam:ListInstanceProfiles", "iam:ListAttachedRolePolicies",
        "iam:ListRolePolicies", "iam:GetRolePolicy",
    ];
    public static readonly string[] BroadPolicies = ["AdministratorAccess", "PowerUserAccess", "IAMFullAccess"];

    public async Task<AwsInventory> CollectAsync(AwsConnection connection, Action<AwsCall> audit, CancellationToken ct)
    {
        var home = RegionEndpoint.GetBySystemName(connection.Regions[0]);
        AWSCredentials credentials;
        using (var sts = new AmazonSecurityTokenServiceClient(home))
        {
            var assumed = await Call(audit, "sts", "AssumeRole", home.SystemName, () => sts.AssumeRoleAsync(new AssumeRoleRequest
            {
                RoleArn = connection.RoleArn, ExternalId = connection.ExternalId, RoleSessionName = "kella-risk-map", DurationSeconds = 900,
            }, ct), _ => 1);
            credentials = new SessionAWSCredentials(assumed.Credentials.AccessKeyId, assumed.Credentials.SecretAccessKey,
                assumed.Credentials.SessionToken);
        }

        var instances = new List<AwsInstance>();
        var groups = new List<AwsSecurityGroup>();
        var addresses = new List<AwsElasticIp>();
        var balancers = new List<AwsLoadBalancer>();
        foreach (var name in connection.Regions)
        {
            var region = RegionEndpoint.GetBySystemName(name);
            using var ec2 = new AmazonEC2Client(credentials, region);
            string? token = null;
            do
            {
                var page = await Call(audit, "ec2", "DescribeInstances", name, () => ec2.DescribeInstancesAsync(
                    new DescribeInstancesRequest { NextToken = token }, ct), r => (r.Reservations ?? []).Sum(x => x.Instances?.Count ?? 0));
                instances.AddRange(MapInstances(page, name));
                token = page.NextToken;
            } while (!string.IsNullOrEmpty(token));
            do
            {
                var page = await Call(audit, "ec2", "DescribeSecurityGroups", name, () => ec2.DescribeSecurityGroupsAsync(
                    new DescribeSecurityGroupsRequest { NextToken = token }, ct), r => r.SecurityGroups?.Count ?? 0);
                groups.AddRange(MapSecurityGroups(page, name));
                token = page.NextToken;
            } while (!string.IsNullOrEmpty(token));
            var eips = await Call(audit, "ec2", "DescribeAddresses", name, () => ec2.DescribeAddressesAsync(new DescribeAddressesRequest(), ct),
                r => r.Addresses?.Count ?? 0);
            addresses.AddRange(MapAddresses(eips, name));

            using var elb = new AmazonElasticLoadBalancingV2Client(credentials, region);
            string? marker = null;
            do
            {
                var page = await Call(audit, "elasticloadbalancing", "DescribeLoadBalancers", name, () => elb.DescribeLoadBalancersAsync(
                    new DescribeLoadBalancersRequest { Marker = marker }, ct), r => r.LoadBalancers?.Count ?? 0);
                foreach (var lb in page.LoadBalancers ?? [])
                {
                    var targets = new List<string>();
                    var targetGroups = await Call(audit, "elasticloadbalancing", "DescribeTargetGroups", name, () => elb.DescribeTargetGroupsAsync(
                        new DescribeTargetGroupsRequest { LoadBalancerArn = lb.LoadBalancerArn }, ct), r => r.TargetGroups?.Count ?? 0);
                    foreach (var group in (targetGroups.TargetGroups ?? []).Where(g => g.TargetType?.Value is null or "instance"))
                    {
                        var health = await Call(audit, "elasticloadbalancing", "DescribeTargetHealth", name, () => elb.DescribeTargetHealthAsync(
                            new DescribeTargetHealthRequest { TargetGroupArn = group.TargetGroupArn }, ct), r => r.TargetHealthDescriptions?.Count ?? 0);
                        targets.AddRange((health.TargetHealthDescriptions ?? []).Select(t => t.Target?.Id).OfType<string>());
                    }
                    balancers.Add(MapLoadBalancer(lb, name, targets));
                }
                marker = page.NextMarker;
            } while (!string.IsNullOrEmpty(marker));
        }

        var roles = new Dictionary<string, (string Name, List<string> Profiles)>();
        using (var iam = new AmazonIdentityManagementServiceClient(credentials, home))
        {
            string? marker = null;
            do
            {
                var page = await Call(audit, "iam", "ListInstanceProfiles", "global", () => iam.ListInstanceProfilesAsync(
                    new ListInstanceProfilesRequest { Marker = marker }, ct), r => r.InstanceProfiles?.Count ?? 0);
                foreach (var profile in page.InstanceProfiles ?? [])
                    foreach (var role in profile.Roles ?? [])
                    {
                        if (!roles.TryGetValue(role.Arn, out var entry)) roles[role.Arn] = entry = (role.RoleName, []);
                        entry.Profiles.Add(profile.Arn);
                    }
                marker = page.IsTruncated == true ? page.Marker : null;
            } while (!string.IsNullOrEmpty(marker));
            var mapped = new List<AwsRole>();
            foreach (var (arn, (name, profiles)) in roles)
            {
                var attached = await Call(audit, "iam", "ListAttachedRolePolicies", "global", () => iam.ListAttachedRolePoliciesAsync(
                    new ListAttachedRolePoliciesRequest { RoleName = name }, ct), r => r.AttachedPolicies?.Count ?? 0);
                var inline = await Call(audit, "iam", "ListRolePolicies", "global", () => iam.ListRolePoliciesAsync(
                    new ListRolePoliciesRequest { RoleName = name }, ct), r => r.PolicyNames?.Count ?? 0);
                var wildcard = false;
                foreach (var policy in inline.PolicyNames ?? [])
                {
                    var document = await Call(audit, "iam", "GetRolePolicy", "global", () => iam.GetRolePolicyAsync(
                        new GetRolePolicyRequest { RoleName = name, PolicyName = policy }, ct), _ => 1);
                    wildcard |= AllowsEverything(WebUtility.UrlDecode(document.PolicyDocument));
                }
                var policies = (attached.AttachedPolicies ?? []).Select(p => p.PolicyName).Concat(inline.PolicyNames ?? []).Order().ToList();
                mapped.Add(new AwsRole(arn, name, profiles, policies, wildcard || policies.Any(BroadPolicies.Contains)));
            }
            return new AwsInventory(connection.Regions, DateTimeOffset.UtcNow, instances, groups, balancers, addresses, mapped);
        }
    }

    private static async Task<T> Call<T>(Action<AwsCall> audit, string service, string operation, string region, Func<Task<T>> call,
        Func<T, int> count)
    {
        if (!Operations.Contains($"{service}:{operation}")) throw new InvalidOperationException($"{service}:{operation} is not an allowed read-only operation.");
        try
        {
            var result = await call();
            audit(new AwsCall(service, operation, region, true, count(result), null));
            return result;
        }
        catch (AmazonServiceException ex)
        {
            audit(new AwsCall(service, operation, region, false, 0, ex.ErrorCode));
            var state = ex.ErrorCode is "Throttling" or "ThrottlingException" or "RequestLimitExceeded" ? "throttled"
                : ex.StatusCode is HttpStatusCode.Forbidden || ex.ErrorCode is "AccessDenied" or "UnauthorizedOperation" or "AccessDeniedException" ? "denied"
                : "error";
            throw new AwsCollectionException(state, $"{service}:{operation} in {region} failed: {ex.ErrorCode}", ex);
        }
    }

    // ---- Response mapping, kept static so fixtures can exercise it without network access. ----

    public static IEnumerable<AwsInstance> MapInstances(DescribeInstancesResponse response, string region) =>
        (response.Reservations ?? []).SelectMany(r => r.Instances ?? []).Where(i => i.State?.Name?.Value != "terminated").Select(i => MapInstance(i, region));

    private static AwsInstance MapInstance(Ec2Instance i, string region) => new(i.InstanceId, region, i.State?.Name?.Value ?? "unknown",
        (i.Tags ?? []).FirstOrDefault(t => t.Key == "Name")?.Value, i.PrivateIpAddress, i.PublicIpAddress,
        (i.SecurityGroups ?? []).Select(g => g.GroupId).ToList(), i.IamInstanceProfile?.Arn);

    public static IEnumerable<AwsSecurityGroup> MapSecurityGroups(DescribeSecurityGroupsResponse response, string region) =>
        (response.SecurityGroups ?? []).Select(g => MapSecurityGroup(g, region));

    private static AwsSecurityGroup MapSecurityGroup(Ec2SecurityGroup g, string region) => new(g.GroupId, region, g.GroupName ?? g.GroupId,
        (g.IpPermissions ?? []).Select(p => new AwsIngress(p.IpProtocol ?? "-1", p.FromPort, p.ToPort,
            (p.Ipv4Ranges ?? []).Select(r => r.CidrIp).Concat((p.Ipv6Ranges ?? []).Select(r => r.CidrIpv6))
                .Concat((p.UserIdGroupPairs ?? []).Select(u => u.GroupId)).OfType<string>().ToList())).ToList());

    public static IEnumerable<AwsElasticIp> MapAddresses(DescribeAddressesResponse response, string region) =>
        (response.Addresses ?? []).Where(a => a.PublicIp is not null).Select(a => new AwsElasticIp(a.PublicIp, a.InstanceId, region));

    public static AwsLoadBalancer MapLoadBalancer(LoadBalancer lb, string region, IReadOnlyList<string> targets) => new(lb.LoadBalancerArn, region,
        lb.LoadBalancerName, lb.Scheme?.Value ?? "unknown", lb.DNSName, lb.SecurityGroups ?? [], targets.Distinct().Order().ToList());

    /// <summary>True when an inline policy allows every action on every resource.</summary>
    public static bool AllowsEverything(string? document)
    {
        if (string.IsNullOrWhiteSpace(document)) return false;
        try
        {
            using var json = JsonDocument.Parse(document);
            if (!json.RootElement.TryGetProperty("Statement", out var statements)) return false;
            var list = statements.ValueKind == JsonValueKind.Array ? statements.EnumerateArray().ToList() : [statements];
            return list.Any(s => s.TryGetProperty("Effect", out var effect) && effect.GetString() == "Allow" &&
                Includes(s, "Action", "*") && Includes(s, "Resource", "*"));
        }
        catch (JsonException) { return false; }

        static bool Includes(JsonElement statement, string name, string value) => statement.TryGetProperty(name, out var field) &&
            (field.ValueKind == JsonValueKind.String ? field.GetString() == value
                : field.ValueKind == JsonValueKind.Array && field.EnumerateArray().Any(x => x.GetString() == value));
    }
}
