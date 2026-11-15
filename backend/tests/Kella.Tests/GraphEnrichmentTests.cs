using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Amazon.EC2.Model;
using Amazon.ElasticLoadBalancingV2;
using Kella.Api;
using Kella.Api.Auth;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Graph;
using Kella.Core.Rules;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Graph;
using Kella.Infrastructure.Graph.Aws;
using Kella.Infrastructure.Pipeline;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using ElbLoadBalancer = Amazon.ElasticLoadBalancingV2.Model.LoadBalancer;

namespace Kella.Tests;

/// <summary>docs/GRAPH-ROADMAP.md Phase G4 (vulnerability and cloud enrichment).</summary>
public class GraphEnrichmentTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private const string Digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    private sealed class FakeAws : IAwsInventorySource
    {
        public AwsInventory? Inventory { get; set; }
        public AwsCollectionException? Failure { get; set; }
        public Task<AwsInventory> CollectAsync(AwsConnection connection, Action<AwsCall> audit, CancellationToken ct)
        {
            audit(new AwsCall("sts", "AssumeRole", connection.Regions[0], Failure is null, 1, Failure?.State));
            if (Failure is not null) throw Failure;
            audit(new AwsCall("ec2", "DescribeInstances", connection.Regions[0], true, Inventory!.Instances.Count, null));
            return Task.FromResult(Inventory);
        }
    }

    private static AwsInventory Inventory() => new(["ap-south-1"], Now,
        [
            new AwsInstance("i-linked", "ap-south-1", "running", "mail-01-ec2", "10.0.0.5", "203.0.113.10", ["sg-ssh"], "arn:aws:iam::111122223333:instance-profile/admin"),
            new AwsInstance("i-lonely", "ap-south-1", "running", "rdp-box", "10.0.0.9", "198.51.100.200", ["sg-rdp"], null),
        ],
        [
            new AwsSecurityGroup("sg-ssh", "ap-south-1", "ssh-anywhere", [new AwsIngress("tcp", 22, 22, ["0.0.0.0/0"]), new AwsIngress("tcp", 443, 443, ["0.0.0.0/0"])]),
            new AwsSecurityGroup("sg-rdp", "ap-south-1", "rdp-anywhere", [new AwsIngress("tcp", 3389, 3389, ["::/0"])]),
            new AwsSecurityGroup("sg-private", "ap-south-1", "internal", [new AwsIngress("tcp", 5432, 5432, ["10.0.0.0/8"])]),
        ],
        [new AwsLoadBalancer("arn:aws:elasticloadbalancing:ap-south-1:111122223333:loadbalancer/app/web/1", "ap-south-1", "web", "internet-facing",
            "web.example", ["sg-ssh"], ["i-linked"])],
        [new AwsElasticIp("198.51.100.201", "i-lonely", "ap-south-1")],
        [new AwsRole("arn:aws:iam::111122223333:role/admin", "admin", ["arn:aws:iam::111122223333:instance-profile/admin"], ["AdministratorAccess"], true)]);

    private static async Task ContainerEventsAsync(GraphAnalysisTests.Fixture f, Guid server, string container, string? ports,
        IEnumerable<(string Advisory, string Package, string Risk)> vulns, DateTimeOffset at)
    {
        await using var db = f.Db();
        var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == f.Org);
        var projector = new GraphEventProjector(new GraphOptions());
        var inventory = new Dictionary<string, string> { ["container"] = container, ["uid"] = new string('a', 64), ["digest"] = Digest };
        if (ports is not null) inventory["ports"] = ports;
        await projector.ProjectAsync(db, new KellaEvent { OrganizationId = f.Org, ServerId = server, Ts = at, Module = "container",
            Type = EventTypes.DockerInventory, Attrs = inventory }, organization, CancellationToken.None);
        foreach (var (advisory, package, risk) in vulns)
            await projector.ProjectAsync(db, new KellaEvent { OrganizationId = f.Org, ServerId = server, Ts = at, Module = "container",
                Type = EventTypes.DockerVulnerability, Attrs = new()
                {
                    ["container"] = container, ["uid"] = new string('a', 64), ["digest"] = Digest, ["advisory"] = advisory,
                    ["package"] = package, ["installed"] = "1.0", ["fixed"] = "1.1", ["risk"] = risk,
                } }, organization, CancellationToken.None);
        await db.SaveChangesAsync();
    }

    private static async Task ScannerAsync(GraphAnalysisTests.Fixture f, Guid server, string status, DateTimeOffset at)
    {
        await using var db = f.Db();
        var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == f.Org);
        var attrs = new Dictionary<string, string> { ["engine"] = "trivy", ["status"] = status };
        if (status == "available") attrs["digest"] = Digest;
        await new GraphEventProjector(new GraphOptions()).ProjectAsync(db, new KellaEvent { OrganizationId = f.Org, ServerId = server, Ts = at,
            Module = "container", Type = EventTypes.DockerScanner, Attrs = attrs }, organization, CancellationToken.None);
        await db.SaveChangesAsync();
    }

    [Fact]
    public async Task Vulnerabilities_are_deduplicated_prioritized_by_reachability_and_tracked_to_verified_fix()
    {
        var f = await GraphAnalysisTests.SeedAsync();
        await ContainerEventsAsync(f, f.Server1, "web", "0.0.0.0:443->443/tcp", [("CVE-2026-0001", "openssl", "critical"), ("CVE-2026-0002", "zlib", "low")], Now.AddHours(-3));
        await ContainerEventsAsync(f, f.Server2, "worker", null, [("CVE-2026-0001", "openssl", "critical")], Now.AddHours(-3));
        await ScannerAsync(f, f.Server2, "unavailable", Now.AddHours(-2));

        await using (var db = f.Db())
        {
            Assert.Equal(2, await db.GraphNodes.CountAsync(n => n.Type == GraphTypes.Nodes.Vulnerability));
            Assert.Equal(3, await db.GraphEdges.CountAsync(e => e.Type == GraphTypes.Edges.HasVuln));
            var priorities = await new GraphVulnerabilities(db).PrioritiesAsync(f.Org, false, CancellationToken.None);
            var top = priorities[0];
            Assert.Equal(("CVE-2026-0001", "web", "internet-reachable", 3), (top.Advisory, top.Container, top.Reachability, top.Customers));
            Assert.Equal(120, top.Score); // critical 10 × internet 3 × (1 + 3 customers)
            Assert.Equal(["203.0.113.10"], top.PublicIps);
            Assert.Equal(6, top.Path.Count);
            var worker = priorities.Single(p => p.Container == "worker");
            Assert.Equal(("not published", 20.0, "unavailable"), (worker.Reachability, worker.Score, worker.ScannerStatus)); // critical 10 × 1 × (1 + customer D)
            Assert.Equal("CVE-2026-0002", priorities[^1].Advisory);
            var risk = await new GraphAnalysis(db).RiskScoresAsync(f.Org, Now, CancellationToken.None);
            Assert.Contains("1 critical and 0 high", risk.Single(r => r.Name == "mail-01").Contributions.Single(c => c.Factor == "vulnerability").Reason);
        }

        // The image is rescanned an hour later without zlib: that finding is verified fixed; openssl was reported again.
        await ContainerEventsAsync(f, f.Server1, "web", "0.0.0.0:443->443/tcp", [("CVE-2026-0001", "openssl", "critical")], Now.AddHours(-1));
        await ScannerAsync(f, f.Server1, "available", Now.AddMinutes(-55));
        await using (var db = f.Db())
        {
            Assert.Equal(1, await new GraphVulnerabilities(db).VerifyFixesAsync(f.Org, Now, CancellationToken.None));
            await db.SaveChangesAsync();
            var all = await new GraphVulnerabilities(db).PrioritiesAsync(f.Org, true, CancellationToken.None);
            Assert.Equal((GraphVulnerabilities.FixedVerified, 0.0), (all.Single(p => p.Advisory == "CVE-2026-0002").State, all.Single(p => p.Advisory == "CVE-2026-0002").Score));
            Assert.Equal(GraphVulnerabilities.Open, all.Single(p => p.Advisory == "CVE-2026-0001" && p.Container == "web").State);
            Assert.DoesNotContain(await new GraphVulnerabilities(db).PrioritiesAsync(f.Org, false, CancellationToken.None), p => p.Advisory == "CVE-2026-0002");
        }
        // Reported again later: re-opened.
        await ContainerEventsAsync(f, f.Server1, "web", "0.0.0.0:443->443/tcp", [("CVE-2026-0002", "zlib", "low")], Now);
        await using (var db = f.Db())
            Assert.Equal(GraphVulnerabilities.Open, (await new GraphVulnerabilities(db).PrioritiesAsync(f.Org, true, CancellationToken.None))
                .Single(p => p.Advisory == "CVE-2026-0002").State);
    }

    [Fact]
    public void Aws_contract_fixtures_map_sdk_responses_and_only_read_operations_are_used()
    {
        Assert.All(AwsSdkInventorySource.Operations, op => Assert.Matches(@"^[a-z0-9]+:(Describe|List|Get|AssumeRole)", op));
        Assert.DoesNotContain(AwsSdkInventorySource.Operations, op => op.Contains(":Create") || op.Contains(":Delete") ||
            op.Contains(":Modify") || op.Contains(":Put") || op.Contains(":Update") || op.Contains(":Attach") || op.Contains(":Authorize"));

        var instances = AwsSdkInventorySource.MapInstances(new DescribeInstancesResponse
        {
            Reservations = [new Reservation { Instances = [
                new Amazon.EC2.Model.Instance { InstanceId = "i-1", State = new InstanceState { Name = Amazon.EC2.InstanceStateName.Running },
                    Tags = [new Tag { Key = "Name", Value = "web-1" }], PrivateIpAddress = "10.0.0.5", PublicIpAddress = "203.0.113.10",
                    SecurityGroups = [new GroupIdentifier { GroupId = "sg-1" }], IamInstanceProfile = new IamInstanceProfile { Arn = "arn:profile" } },
                new Amazon.EC2.Model.Instance { InstanceId = "i-gone", State = new InstanceState { Name = Amazon.EC2.InstanceStateName.Terminated } },
                new Amazon.EC2.Model.Instance { InstanceId = "i-bare" },
            ] }],
        }, "ap-south-1").ToList();
        Assert.Equal(["i-1", "i-bare"], instances.Select(i => i.InstanceId));
        var first = instances[0];
        Assert.Equal(("i-1", "ap-south-1", "running", "web-1", "10.0.0.5", "203.0.113.10", "arn:profile"),
            (first.InstanceId, first.Region, first.State, first.Name, first.PrivateIp, first.PublicIp, first.InstanceProfileArn));
        Assert.Equal(["sg-1"], instances[0].SecurityGroupIds);
        Assert.Empty(instances[1].SecurityGroupIds);

        var group = Assert.Single(AwsSdkInventorySource.MapSecurityGroups(new DescribeSecurityGroupsResponse
        {
            SecurityGroups = [new SecurityGroup { GroupId = "sg-1", GroupName = "web", IpPermissions = [
                new IpPermission { IpProtocol = "tcp", FromPort = 22, ToPort = 22, Ipv4Ranges = [new IpRange { CidrIp = "0.0.0.0/0" }] },
                new IpPermission { IpProtocol = "-1", Ipv6Ranges = [new Ipv6Range { CidrIpv6 = "::/0" }] },
                new IpPermission { IpProtocol = "tcp", FromPort = 5432, ToPort = 5432, UserIdGroupPairs = [new UserIdGroupPair { GroupId = "sg-app" }] },
            ] }],
        }, "ap-south-1"));
        var open = GraphCloud.OpenToWorld(group).ToList();
        Assert.Equal(["22/tcp", "all traffic"], open.Select(o => o.Label));
        Assert.All(open, o => Assert.True(o.Sensitive));
        Assert.Equal(["sg-app"], group.Ingress[2].Sources);

        Assert.Equal(new AwsElasticIp("198.51.100.5", "i-1", "eu-west-1"), Assert.Single(AwsSdkInventorySource.MapAddresses(new DescribeAddressesResponse
        {
            Addresses = [new Address { PublicIp = "198.51.100.5", InstanceId = "i-1" }],
        }, "eu-west-1")));
        var lb = AwsSdkInventorySource.MapLoadBalancer(new ElbLoadBalancer
        {
            LoadBalancerArn = "arn:lb", LoadBalancerName = "web", Scheme = LoadBalancerSchemeEnum.InternetFacing, DNSName = "web.example",
        }, "eu-west-1", ["i-2", "i-1", "i-2"]);
        Assert.Equal("internet-facing", lb.Scheme);
        Assert.Equal(["i-1", "i-2"], lb.TargetInstanceIds);
        Assert.Empty(lb.SecurityGroupIds);

        Assert.True(AwsSdkInventorySource.AllowsEverything("""{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}"""));
        Assert.True(AwsSdkInventorySource.AllowsEverything("""{"Statement":[{"Effect":"Allow","Action":["s3:Get*","*"],"Resource":["*"]}]}"""));
        Assert.False(AwsSdkInventorySource.AllowsEverything("""{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"""));
        Assert.False(AwsSdkInventorySource.AllowsEverything("""{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"""));
        Assert.False(AwsSdkInventorySource.AllowsEverything("not json"));
        Assert.Matches(GraphCloud.RoleArn(), "arn:aws:iam::111122223333:role/kella-read-only");
        Assert.DoesNotMatch(GraphCloud.RoleArn(), "arn:aws:iam::1111:role/x");
    }

    [Fact]
    public async Task Cloud_inventory_joins_the_graph_and_failures_keep_stale_data()
    {
        var f = await GraphAnalysisTests.SeedAsync(configure: o =>
        {
            o.Settings[GraphCloud.RoleSetting] = "arn:aws:iam::111122223333:role/kella";
            o.Settings[GraphCloud.ExternalIdSetting] = "kella-test";
            o.Settings[GraphCloud.RegionsSetting] = "ap-south-1";
        });
        await ContainerEventsAsync(f, f.Server1, "web", "0.0.0.0:443->443/tcp", [("CVE-2026-0001", "openssl", "critical")], Now.AddHours(-3));
        var aws = new FakeAws { Inventory = Inventory() };
        await using (var db = f.Db())
        {
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == f.Org);
            var status = (await GraphCloud.CollectAsync(db, aws, organization, Now, force: false, CancellationToken.None))!;
            await db.SaveChangesAsync();
            Assert.Equal(("ok", 2, 3, 1, 1), (status.State, status.Instances, status.SecurityGroups, status.LoadBalancers, status.Roles));
            Assert.Equal(2, await db.AuditLog.CountAsync(a => a.Verb == "graph.aws.call"));
            // Not due again within the hour.
            Assert.Equal(status.LastAttemptAt, (await GraphCloud.CollectAsync(db, aws, organization, Now.AddMinutes(5), false, CancellationToken.None))!.LastAttemptAt);
        }

        await using (var db = f.Db())
        {
            var server = await db.GraphNodes.SingleAsync(n => n.Type == GraphTypes.Nodes.Server && n.Key == f.Server1.ToString("D"));
            var linked = await db.GraphNodes.SingleAsync(n => n.Key == "i-linked");
            Assert.True(await db.GraphEdges.AnyAsync(e => e.Type == GraphTypes.Edges.HostedOn && e.FromId == server.Id && e.ToId == linked.Id));
            Assert.Equal("22/tcp,443/tcp", (await db.GraphNodes.SingleAsync(n => n.Key == "sg-ssh")).Properties["openToWorld"]);
            Assert.Equal("", (await db.GraphNodes.SingleAsync(n => n.Key == "sg-private")).Properties["sensitiveOpen"]);

            // Hybrid exposure: agent server gains the security-group view; the unmanaged instance has its own row.
            var exposure = await new GraphAnalysis(db).ExposureAsync(f.Org, CancellationToken.None);
            var mail1 = exposure.Single(r => r.Server == "mail-01");
            Assert.Equal("agent+aws", mail1.Source);
            Assert.Contains("22/tcp open to the internet", mail1.OpenToWorld!);
            var lonely = exposure.Single(r => r.Server == "rdp-box");
            Assert.Equal("aws", lonely.Source);
            Assert.Equal(["198.51.100.200", "198.51.100.201"], lonely.PublicIps);
            Assert.Equal(["3389/tcp open to the internet"], lonely.OpenToWorld);

            // Hybrid blast radius: from the internet-facing load balancer to the customers on the agent server behind it.
            var lb = await db.GraphNodes.SingleAsync(n => n.Type == GraphTypes.Nodes.LoadBalancer);
            var blast = (await new GraphAnalysis(db).BlastRadiusAsync(new GraphQueryService.Scope(f.Org), lb.Id, 5, CancellationToken.None))!;
            Assert.Equal(["Customer A", "Customer B", "Customer C"], blast.Tenants.Select(t => t.Name).Order());
            var priorities = await new GraphVulnerabilities(db).PrioritiesAsync(f.Org, false, CancellationToken.None);
            Assert.Contains("203.0.113.10", priorities.Single().PublicIps);

            // G4.6 cloud rules: open sensitive ports, vulnerable services behind a public load balancer, broad IAM role.
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == f.Org);
            var findings = (await GraphRollups.EvaluateRulesAsync(db, organization, Now, CancellationToken.None))
                .Where(x => x.Match.RuleCode.StartsWith("graph.cloud_")).ToList();
            await db.SaveChangesAsync();
            Assert.Equal([GraphRule.CloudBroadIamRole, GraphRule.CloudLoadBalancerVulnerable, GraphRule.CloudOpenSensitivePort, GraphRule.CloudOpenSensitivePort],
                findings.Select(x => x.Match.RuleCode).Order());
            Assert.All(findings, x => Assert.Empty(x.Match.Actions));
            Assert.Equal(f.Server1, findings.Single(x => x.Match.Evidence.GetValueOrDefault("securityGroup") == "sg-ssh").Event.ServerId);
            Assert.Equal(Guid.Empty, findings.Single(x => x.Match.Evidence.GetValueOrDefault("securityGroup") == "sg-rdp").Event.ServerId);
            Assert.Equal("CVE-2026-0001", findings.Single(x => x.Match.RuleCode == GraphRule.CloudLoadBalancerVulnerable).Match.Evidence["advisories"]);
        }

        // Connector failure: the last projected cloud data stays and is reported stale.
        aws.Failure = new AwsCollectionException("throttled", "ec2:DescribeInstances in ap-south-1 failed: RequestLimitExceeded");
        await using (var db = f.Db())
        {
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == f.Org);
            var status = (await GraphCloud.CollectAsync(db, aws, organization, Now.AddHours(2), force: false, CancellationToken.None))!;
            await db.SaveChangesAsync();
            Assert.Equal(("throttled", true, Now), (status.State, status.Stale, status.LastSuccessAt));
            Assert.Equal(2, await db.GraphNodes.CountAsync(n => n.Type == GraphTypes.Nodes.CloudInstance && n.RemovedAt == null));
            Assert.Equal(1, await db.AuditLog.CountAsync(a => a.Verb == "graph.aws.call_failed"));
        }

        // A later successful snapshot without the lonely instance removes it.
        aws.Failure = null;
        aws.Inventory = Inventory() with { Instances = [Inventory().Instances[0]] };
        await using (var db = f.Db())
        {
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == f.Org);
            await GraphCloud.CollectAsync(db, aws, organization, Now.AddHours(4), force: false, CancellationToken.None);
            await db.SaveChangesAsync();
            Assert.NotNull((await db.GraphNodes.SingleAsync(n => n.Key == "i-lonely")).RemovedAt);
            Assert.Null((await db.GraphNodes.SingleAsync(n => n.Key == "i-linked")).RemovedAt);
        }

        // Another organization with the same IDs sees none of this organization's cloud data.
        var other = await GraphAnalysisTests.SeedAsync(f.Options);
        await using (var db = other.Db())
            Assert.False(await db.GraphNodes.AnyAsync(n => n.Type == GraphTypes.Nodes.CloudInstance));
    }

    [Fact]
    public async Task Api_configures_aws_lists_vulnerabilities_and_records_acknowledgement()
    {
        var aws = new FakeAws { Inventory = Inventory() };
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:Postgres", "");
            b.UseSetting("Kella:RunPipelineInApi", "true");
            b.UseSetting("Kella:Monitoring:CheckIntervalSeconds", "3600");
            b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
            b.UseSetting("Kella:Jwt:SecureCookies", "false");
            b.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
            b.UseSetting("Kella:Commands:PrivateKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
            b.ConfigureServices(s => s.Replace(ServiceDescriptor.Singleton<IAwsInventorySource>(aws)));
        });
        using var scope = factory.Services.CreateScope();
        var f = await GraphAnalysisTests.SeedAsync(scope.ServiceProvider.GetRequiredService<DbContextOptions<KellaDbContext>>());
        await ContainerEventsAsync(f, f.Server1, "web", "0.0.0.0:443->443/tcp", [("CVE-2026-0001", "openssl", "critical")], Now.AddHours(-3));
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(f.Org);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var tokens = scope.ServiceProvider.GetRequiredService<AuthTokens>();
        HttpClient Client(UserRole role)
        {
            var user = new User { OrganizationId = f.Org, Email = $"g4-{Guid.NewGuid():N}@example.test", Name = "U", Role = role };
            var session = tokens.CreateSession(user);
            db.AddRange(user, session);
            db.SaveChanges();
            var client = factory.CreateClient();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(user, session));
            return client;
        }
        using var admin = Client(UserRole.Admin);
        using var responder = Client(UserRole.Responder);
        using var viewer = Client(UserRole.Viewer);

        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PutAsJsonAsync("/api/settings/graph/aws", new GraphAwsInput("not-an-arn", ["ap-south-1"]))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PutAsJsonAsync("/api/settings/graph/aws",
            new GraphAwsInput("arn:aws:iam::111122223333:role/kella", ["ap-south-1"]))).StatusCode);
        var saved = await admin.PutAsJsonAsync("/api/settings/graph/aws", new GraphAwsInput("arn:aws:iam::111122223333:role/kella", ["ap-south-1"]));
        var externalId = (await saved.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("externalId").GetString()!;
        Assert.StartsWith("kella-", externalId);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.PostAsync("/api/graph/refresh", null)).StatusCode);
        var settings = await admin.GetFromJsonAsync<JsonElement>("/api/settings/graph/aws");
        Assert.Equal(externalId, settings.GetProperty("externalId").GetString());
        Assert.Equal("ok", settings.GetProperty("status").GetProperty("state").GetString());
        Assert.Equal("ok", (await admin.GetFromJsonAsync<JsonElement>("/api/graph/status")).GetProperty("sources").GetProperty("aws").GetProperty("state").GetString());
        Assert.True(await db.AuditLog.AnyAsync(a => a.Verb == "graph.aws.configured"));

        var vulns = await responder.GetFromJsonAsync<JsonElement>("/api/graph/vulnerabilities");
        var top = vulns.GetProperty("items")[0];
        Assert.Equal(("CVE-2026-0001", "internet-reachable"), (top.GetProperty("advisory").GetString(), top.GetProperty("reachability").GetString()));
        var edge = top.GetProperty("edgeId").GetGuid();
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsync($"/api/graph/vulnerabilities/{edge}/acknowledge", null)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await responder.PostAsync($"/api/graph/vulnerabilities/{edge}/acknowledge", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await responder.PostAsync($"/api/graph/vulnerabilities/{edge}/acknowledge", null)).StatusCode);
        Assert.True(await db.AuditLog.AnyAsync(a => a.Verb == "graph.vulnerability.acknowledged" && a.Target == $"graph-edge:{edge}"));

        // The organization-level cloud finding (unmanaged RDP instance) became an incident without a server.
        Assert.True(await db.Incidents.AsNoTracking().AnyAsync(i => i.Subtype == GraphRule.CloudOpenSensitivePort && i.ServerId == null));
        Assert.True(await db.Incidents.AsNoTracking().AnyAsync(i => i.Subtype == GraphRule.CloudBroadIamRole && i.ServerId == f.Server1));
    }
}
