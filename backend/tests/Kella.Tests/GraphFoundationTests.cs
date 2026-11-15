using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Kella.Api;
using Kella.Api.Auth;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Graph;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Graph;
using Kella.Infrastructure.Pipeline;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

/// <summary>docs/GRAPH-ROADMAP.md Phase G1 (graph foundation).</summary>
public class GraphFoundationTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-15T12:00:00Z");

    private sealed class World
    {
        public required DbContextOptions<KellaDbContext> Options { get; init; }
        public Guid Org { get; init; }
        public Guid Server { get; init; }
        public Guid TenantA { get; init; }
        public Guid TenantB { get; init; }

        public KellaDbContext Db()
        {
            var org = new OrgContext();
            org.Set(Org);
            return new KellaDbContext(Options, org);
        }
    }

    private static async Task<World> SeedAsync(string? name = null, bool enabled = true, Guid? org = null)
    {
        var options = new DbContextOptionsBuilder<KellaDbContext>().UseInMemoryDatabase(name ?? Guid.NewGuid().ToString()).Options;
        var organization = new Organization { Name = "Graph org" };
        if (org is Guid id) organization.Id = id;
        if (enabled) organization.Settings[GraphOptions.EnabledSetting] = "true";
        var tenantA = new Tenant { OrganizationId = organization.Id, Name = "Tenant A" };
        var tenantB = new Tenant { OrganizationId = organization.Id, Name = "Tenant B" };
        var server = new Server
        {
            OrganizationId = organization.Id, Name = "mail-01", Hostname = "mail-01", Status = ServerStatus.Online,
            PublicIp = "203.0.113.10", Detected = ["postfix", "dovecot"],
            Capabilities = new() { ["ip.postfix.smtp_bind_v4"] = "203.0.113.11" },
        };
        organization.Settings[MailSendingAddress.Key(server.Id)] = "203.0.113.11";
        await using (var db = new KellaDbContext(options, new OrgContext()))
        {
            db.AddRange(organization, tenantA, tenantB, server,
                new Asset { OrganizationId = organization.Id, TenantId = tenantA.Id, ServerId = server.Id, Kind = AssetKind.Mailbox, Identifier = "Alice@Tenant-A.test" },
                new Asset { OrganizationId = organization.Id, TenantId = tenantB.Id, ServerId = server.Id, Kind = AssetKind.Mailbox, Identifier = "bob@tenant-b.test" },
                new Asset { OrganizationId = organization.Id, TenantId = tenantA.Id, ServerId = server.Id, Kind = AssetKind.Domain, Identifier = "tenant-a.test" },
                new Asset { OrganizationId = organization.Id, ServerId = server.Id, Kind = AssetKind.Database, Identifier = "ignored" });
            await db.SaveChangesAsync();
        }
        return new World { Options = options, Org = organization.Id, Server = server.Id, TenantA = tenantA.Id, TenantB = tenantB.Id };
    }

    private static async Task<GraphInventory.Result> ReconcileAsync(World world, DateTimeOffset at, GraphOptions? options = null)
    {
        await using var db = world.Db();
        var result = await new GraphInventory(options ?? new GraphOptions()).ReconcileAsync(db, world.Org, at, CancellationToken.None);
        await db.SaveChangesAsync();
        return result;
    }

    private static KellaEvent Attack(World world, string type, string ip, DateTimeOffset at, string? user = null) => new()
    {
        OrganizationId = world.Org, ServerId = world.Server, Ts = at, SourceIp = ip,
        Module = type.Split('.')[0], Type = type, Attrs = user is null ? [] : new() { ["user"] = user },
    };

    private static async Task ProjectAsync(World world, IEnumerable<KellaEvent> events, GraphOptions? options = null)
    {
        var projector = new GraphEventProjector(options ?? new GraphOptions());
        await using var db = world.Db();
        var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == world.Org);
        var pending = 0;
        foreach (var evt in events)
        {
            await projector.ProjectAsync(db, evt, organization, CancellationToken.None);
            if (++pending % 500 == 0) await db.SaveChangesAsync();
        }
        await db.SaveChangesAsync();
    }

    [Fact]
    public void Registry_rejects_unknown_types_wrong_endpoints_and_missing_properties()
    {
        Assert.Throws<ArgumentException>(() => GraphTypes.ValidateNode("Printer", "x", new Dictionary<string, string>()));
        Assert.Throws<ArgumentException>(() => GraphTypes.ValidateNode(GraphTypes.Nodes.Server, "x", new Dictionary<string, string>()));
        Assert.Throws<ArgumentException>(() => GraphTypes.ValidateNode(GraphTypes.Nodes.IpAddress, "", new Dictionary<string, string>()));
        Assert.Throws<ArgumentException>(() => GraphTypes.ValidateEdge("depends_on", GraphTypes.Nodes.Server, GraphTypes.Nodes.Service));
        Assert.Throws<ArgumentException>(() => GraphTypes.ValidateEdge(GraphTypes.Edges.AttackedBy, GraphTypes.Nodes.AttackerIp, GraphTypes.Nodes.Server));
        GraphTypes.ValidateNode(GraphTypes.Nodes.Server, "id", new Dictionary<string, string> { ["name"] = "mail-01" });
        GraphTypes.ValidateEdge(GraphTypes.Edges.SendsViaIp, GraphTypes.Nodes.Mailbox, GraphTypes.Nodes.IpAddress);
        Assert.All(GraphTypes.EdgeEndpoints.Values.SelectMany(pairs => pairs), pair =>
        {
            Assert.True(GraphTypes.IsNodeType(pair.From));
            Assert.True(GraphTypes.IsNodeType(pair.To));
        });
    }

    [Fact]
    public async Task Backfill_builds_inventory_with_ownership_sending_ips_and_services()
    {
        var world = await SeedAsync();
        var result = await ReconcileAsync(world, Now);
        Assert.True(result.Changed);
        await using var db = world.Db();
        var nodes = await db.GraphNodes.ToListAsync();
        var edges = await db.GraphEdges.ToListAsync();
        GraphNode Node(string type, string key) => nodes.Single(n => n.Type == type && n.Key == key);
        bool Edge(string type, GraphNode from, GraphNode to) => edges.Any(e => e.Type == type && e.FromId == from.Id && e.ToId == to.Id);

        var server = Node(GraphTypes.Nodes.Server, world.Server.ToString("D"));
        var alice = Node(GraphTypes.Nodes.Mailbox, "alice@tenant-a.test");
        var bob = Node(GraphTypes.Nodes.Mailbox, "bob@tenant-b.test");
        var sending = Node(GraphTypes.Nodes.IpAddress, "203.0.113.11");
        Assert.Equal(world.TenantA, alice.TenantId);
        Assert.True(Edge(GraphTypes.Edges.HostedOn, alice, server));
        Assert.True(Edge(GraphTypes.Edges.OwnedBy, alice, Node(GraphTypes.Nodes.Tenant, world.TenantA.ToString("D"))));
        Assert.True(Edge(GraphTypes.Edges.OwnedBy, bob, Node(GraphTypes.Nodes.Tenant, world.TenantB.ToString("D"))));
        Assert.True(Edge(GraphTypes.Edges.SendsViaIp, alice, sending));
        Assert.True(Edge(GraphTypes.Edges.SendsViaIp, bob, sending));
        Assert.True(Edge(GraphTypes.Edges.SendsViaIp, server, sending));
        Assert.True(Edge(GraphTypes.Edges.ExposedOn, server, Node(GraphTypes.Nodes.IpAddress, "203.0.113.10")));
        Assert.True(Edge(GraphTypes.Edges.Runs, server, Node(GraphTypes.Nodes.Service, $"{world.Server:D}:postfix")));
        Assert.Single(nodes, n => n.Type == GraphTypes.Nodes.Domain);
        Assert.DoesNotContain(nodes, n => n.Key == "ignored");
        // Confirmed and bind IP are the same address: one node, one server edge.
        Assert.Single(edges, e => e.Type == GraphTypes.Edges.SendsViaIp && e.FromId == server.Id);

        var state = await db.GraphStates.SingleAsync();
        Assert.Equal(nodes.Count, state.NodeCount);
        Assert.Equal(edges.Count, state.EdgeCount);
        Assert.NotNull(state.BackfilledAt);

        Assert.False((await ReconcileAsync(world, Now.AddMinutes(10))).Changed);
    }

    [Fact]
    public async Task Ten_thousand_attacks_become_one_aggregated_edge()
    {
        var world = await SeedAsync();
        await ReconcileAsync(world, Now);
        await ProjectAsync(world, Enumerable.Range(0, 10_000)
            .Select(i => Attack(world, EventTypes.SshAuthFailed, "198.51.100.7", Now.AddSeconds(i))));
        await ProjectAsync(world, Enumerable.Range(0, 30)
            .Select(i => Attack(world, EventTypes.MailAuthFailed, "::ffff:198.51.100.7", Now.AddSeconds(i), "ALICE@tenant-a.test")));

        await using var db = world.Db();
        var attacker = await db.GraphNodes.SingleAsync(n => n.Type == GraphTypes.Nodes.AttackerIp);
        Assert.Equal("198.51.100.7", attacker.Key);
        var attacks = await db.GraphEdges.Where(e => e.Type == GraphTypes.Edges.AttackedBy).ToListAsync();
        Assert.Equal(2, attacks.Count);
        var server = await db.GraphNodes.SingleAsync(n => n.Type == GraphTypes.Nodes.Server);
        var alice = await db.GraphNodes.SingleAsync(n => n.Key == "alice@tenant-a.test");
        var onServer = attacks.Single(e => e.FromId == server.Id);
        Assert.Equal(10_000, onServer.Count);
        Assert.Equal(Now, onServer.FirstSeen);
        Assert.Equal(Now.AddSeconds(9_999), onServer.LastSeen);
        var onMailbox = attacks.Single(e => e.FromId == alice.Id);
        Assert.Equal(30, onMailbox.Count);
        Assert.Equal(world.TenantA, onMailbox.TenantId);
        Assert.Null(onServer.TenantId);
    }

    [Fact]
    public async Task Flag_off_and_unknown_inventory_write_nothing()
    {
        var off = await SeedAsync(enabled: false);
        await ReconcileAsync(off, Now);
        await ProjectAsync(off, [Attack(off, EventTypes.SshAuthFailed, "198.51.100.7", Now)]);
        await using (var db = off.Db())
            Assert.False(await db.GraphNodes.AnyAsync(n => n.Type == GraphTypes.Nodes.AttackerIp));

        var notBackfilled = await SeedAsync();
        await ProjectAsync(notBackfilled, [Attack(notBackfilled, EventTypes.SshAuthFailed, "198.51.100.7", Now)]);
        await using (var db = notBackfilled.Db())
            Assert.False(await db.GraphNodes.AnyAsync());

        var on = await SeedAsync();
        await ReconcileAsync(on, Now);
        await ProjectAsync(on, [
            Attack(on, EventTypes.SshAuthFailed, "not-an-ip", Now),
            Attack(on, EventTypes.MailMessageQueued, "198.51.100.8", Now),
            Attack(on, EventTypes.MailAuthSucceeded, "198.51.100.9", Now, "unknown@elsewhere.test"),
        ]);
        await using (var db = on.Db())
            Assert.DoesNotContain(await db.GraphNodes.Select(n => n.Key).ToListAsync(), key => key.StartsWith("198.51.100."));
    }

    [Fact]
    public async Task Attacker_cap_evicts_the_oldest_stale_attacker_or_reports_the_limit()
    {
        var options = new GraphOptions(MaxAttackers: 3, AttackerTtlDays: 30);
        var world = await SeedAsync();
        await ReconcileAsync(world, Now);
        await ProjectAsync(world, [
            Attack(world, EventTypes.SshAuthFailed, "198.51.100.1", Now.AddDays(-60)),
            Attack(world, EventTypes.SshAuthFailed, "198.51.100.2", Now.AddDays(-45)),
            Attack(world, EventTypes.SshAuthFailed, "198.51.100.3", Now.AddDays(-1)),
            Attack(world, EventTypes.SshAuthFailed, "198.51.100.4", Now),
        ], options);
        await using (var db = world.Db())
        {
            var attackers = await db.GraphNodes.Where(n => n.Type == GraphTypes.Nodes.AttackerIp).Select(n => n.Key).ToListAsync();
            Assert.Equal(["198.51.100.2", "198.51.100.3", "198.51.100.4"], attackers.Order());
            Assert.Equal(3, await db.GraphEdges.CountAsync(e => e.Type == GraphTypes.Edges.AttackedBy));
        }
        await ProjectAsync(world, [
            Attack(world, EventTypes.SshAuthFailed, "198.51.100.5", Now),
            Attack(world, EventTypes.SshAuthFailed, "198.51.100.6", Now),
        ], options);
        await using (var db = world.Db())
        {
            var attackers = await db.GraphNodes.Where(n => n.Type == GraphTypes.Nodes.AttackerIp).Select(n => n.Key).ToListAsync();
            Assert.Equal(["198.51.100.3", "198.51.100.4", "198.51.100.5"], attackers.Order());
            Assert.Contains("Attacker limit of 3", (await db.GraphStates.SingleAsync()).LimitReached);
        }
    }

    [Fact]
    public async Task Node_limit_is_reported_instead_of_silently_dropping()
    {
        var world = await SeedAsync();
        await ReconcileAsync(world, Now, new GraphOptions(MaxNodes: 4));
        await using var db = world.Db();
        var state = await db.GraphStates.SingleAsync();
        Assert.Equal(4, await db.GraphNodes.CountAsync());
        Assert.Contains("Node limit of 4", state.LimitReached);
        Assert.NotNull(state.LimitReachedAt);
    }

    [Fact]
    public async Task Lifecycle_marks_removed_inventory_and_expires_stale_telemetry()
    {
        var world = await SeedAsync();
        await ReconcileAsync(world, Now);
        await ProjectAsync(world, [
            Attack(world, EventTypes.SshAuthFailed, "198.51.100.1", Now.AddDays(-40)),
            Attack(world, EventTypes.SshAuthFailed, "198.51.100.2", Now),
            Attack(world, EventTypes.MailAuthSucceeded, "192.0.2.50", Now.AddDays(-100), "alice@tenant-a.test"),
            Attack(world, EventTypes.MailAuthSucceeded, "192.0.2.51", Now, "alice@tenant-a.test"),
        ]);
        await using (var db = world.Db())
        {
            db.Assets.Remove(await db.Assets.SingleAsync(a => a.Identifier == "bob@tenant-b.test"));
            await db.SaveChangesAsync();
        }
        var result = await ReconcileAsync(world, Now.AddMinutes(10));
        Assert.Equal(1, result.NodesRemoved);
        await using (var db = world.Db())
        {
            var bob = await db.GraphNodes.SingleAsync(n => n.Key == "bob@tenant-b.test");
            Assert.NotNull(bob.RemovedAt);
            Assert.False(await db.GraphEdges.AnyAsync(e => e.FromId == bob.Id || e.ToId == bob.Id));
            var keys = await db.GraphNodes.Select(n => n.Key).ToListAsync();
            Assert.DoesNotContain("198.51.100.1", keys); // attack older than 30 days and its orphan attacker
            Assert.DoesNotContain("192.0.2.50", keys);   // login older than 90 days
            Assert.Contains("198.51.100.2", keys);
            Assert.Contains("192.0.2.51", keys);
        }

        // Disabling the server removes its relationships, including telemetry pointing at it.
        await using (var db = world.Db())
        {
            (await db.Servers.SingleAsync()).Status = ServerStatus.Disabled;
            await db.SaveChangesAsync();
        }
        await ReconcileAsync(world, Now.AddMinutes(20));
        await using (var db = world.Db())
        {
            var server = await db.GraphNodes.SingleAsync(n => n.Type == GraphTypes.Nodes.Server);
            Assert.NotNull(server.RemovedAt);
            Assert.False(await db.GraphEdges.AnyAsync(e => e.FromId == server.Id || e.ToId == server.Id));
            Assert.False(await db.GraphNodes.AnyAsync(n => n.Type == GraphTypes.Nodes.AttackerIp));
            var state = await db.GraphStates.SingleAsync();
            Assert.Equal(await db.GraphNodes.CountAsync(), state.NodeCount);
            Assert.Equal(await db.GraphEdges.CountAsync(), state.EdgeCount);
        }

        // Re-enabling restores the node.
        await using (var db = world.Db())
        {
            (await db.Servers.SingleAsync()).Status = ServerStatus.Online;
            await db.SaveChangesAsync();
        }
        await ReconcileAsync(world, Now.AddMinutes(30));
        await using (var db = world.Db())
            Assert.Null((await db.GraphNodes.SingleAsync(n => n.Type == GraphTypes.Nodes.Server)).RemovedAt);
    }

    [Fact]
    public async Task Traversal_is_capped_cycle_safe_scoped_and_isolated_between_organizations()
    {
        var name = Guid.NewGuid().ToString();
        var world = await SeedAsync(name);
        var other = await SeedAsync(name); // Same IPs, mailbox names and attacker in a second organization.
        foreach (var w in new[] { world, other })
        {
            await ReconcileAsync(w, Now);
            await ProjectAsync(w, [
                Attack(w, EventTypes.MailAuthFailed, "198.51.100.7", Now, "alice@tenant-a.test"),
                Attack(w, EventTypes.MailAuthFailed, "198.51.100.7", Now, "bob@tenant-b.test"),
            ]);
        }

        await using var db = world.Db();
        var graph = new GraphQueryService(db);
        var scope = new GraphQueryService.Scope(world.Org);
        var alice = await db.GraphNodes.SingleAsync(n => n.Key == "alice@tenant-a.test");

        var one = (await graph.TraverseAsync(scope, alice.Id, 1, CancellationToken.None))!;
        Assert.All(one.Nodes, n => Assert.True(one.Depth[n.Id] <= 1));
        Assert.Contains(one.Nodes, n => n.Type == GraphTypes.Nodes.AttackerIp);
        Assert.DoesNotContain(one.Nodes, n => n.Key == "bob@tenant-b.test");

        // The shared sending IP and the shared attacker both lead to the other customer's mailbox (cycle).
        var two = (await graph.TraverseAsync(scope, alice.Id, 2, CancellationToken.None))!;
        Assert.Contains(two.Nodes, n => n.Key == "bob@tenant-b.test");
        Assert.Equal(two.Nodes.Count, two.Nodes.Select(n => n.Id).Distinct().Count());
        Assert.All(two.Nodes.Concat(await db.GraphNodes.IgnoreQueryFilters().Where(n => n.OrganizationId == other.Org).ToListAsync())
            .Where(n => n.OrganizationId == other.Org), n => Assert.DoesNotContain(two.Nodes, m => m.Id == n.Id));
        Assert.All(two.Nodes, n => Assert.Equal(world.Org, n.OrganizationId));
        Assert.All(two.Edges, e => Assert.Equal(world.Org, e.OrganizationId));

        var deep = (await graph.TraverseAsync(scope, alice.Id, 99, CancellationToken.None))!;
        Assert.True(deep.Depth.Values.Max() <= GraphQueryService.MaxDepth);
        Assert.False(deep.Truncated);

        var capped = (await new GraphQueryService(db, maxRows: 5).TraverseAsync(scope, alice.Id, 6, CancellationToken.None))!;
        Assert.True(capped.Truncated);
        Assert.True(capped.Nodes.Count + capped.Edges.Count <= 5);

        // A customer-restricted viewer walks only that customer's relationships.
        var restricted = new GraphQueryService.Scope(world.Org, TenantId: world.TenantA);
        var own = (await graph.TraverseAsync(restricted, alice.Id, 6, CancellationToken.None))!;
        Assert.DoesNotContain(own.Nodes, n => n.TenantId == world.TenantB || n.Key == "bob@tenant-b.test");
        Assert.All(own.Edges, e => Assert.Equal(world.TenantA, e.TenantId));
        var bob = await db.GraphNodes.SingleAsync(n => n.Key == "bob@tenant-b.test");
        Assert.Null(await graph.TraverseAsync(restricted, bob.Id, 1, CancellationToken.None));
        var foreign = await db.GraphNodes.IgnoreQueryFilters().FirstAsync(n => n.OrganizationId == other.Org);
        Assert.Null(await graph.TraverseAsync(scope, foreign.Id, 1, CancellationToken.None));
    }

    [Fact]
    public async Task Pipeline_projects_each_event_receipt_once_and_api_enforces_flag_roles_and_scope()
    {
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
        });
        using var agent = factory.CreateClient();
        var enroll = await agent.PostAsJsonAsync("/api/agent/enroll",
            new EnrollRequest(DatabaseSeeder.DevEnrollmentKey, $"graph-{Guid.NewGuid():N}", "Ubuntu 24.04", 2, 2048, "203.0.113.20", "0.1.0"));
        enroll.EnsureSuccessStatusCode();
        var enrolled = (await enroll.Content.ReadFromJsonAsync<EnrollResponse>())!;
        agent.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", enrolled.AgentToken);

        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = (await db.Servers.IgnoreQueryFilters().AsNoTracking().SingleAsync(s => s.Id == enrolled.ServerId)).OrganizationId;
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org);
        var tenant = new Tenant { OrganizationId = org, Name = "Graph tenant" };
        var other = new Tenant { OrganizationId = org, Name = "Other tenant" };
        var owner = new User { OrganizationId = org, Email = $"graph-owner-{Guid.NewGuid():N}@example.test", Name = "Owner", Role = UserRole.Owner };
        var viewer = new User { OrganizationId = org, Email = $"graph-viewer-{Guid.NewGuid():N}@example.test", Name = "Viewer", Role = UserRole.Viewer, TenantAccessId = tenant.Id };
        db.AddRange(tenant, other, owner, viewer,
            new Asset { OrganizationId = org, TenantId = tenant.Id, ServerId = enrolled.ServerId, Kind = AssetKind.Mailbox, Identifier = "ops@graph.test" },
            new Asset { OrganizationId = org, TenantId = other.Id, ServerId = enrolled.ServerId, Kind = AssetKind.Mailbox, Identifier = "sales@other.test" });
        var tokens = scope.ServiceProvider.GetRequiredService<AuthTokens>();
        var ownerSession = tokens.CreateSession(owner);
        var viewerSession = tokens.CreateSession(viewer);
        db.AddRange(ownerSession, viewerSession);
        await db.SaveChangesAsync();
        using var ownerClient = factory.CreateClient();
        ownerClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(owner, ownerSession));
        using var viewerClient = factory.CreateClient();
        viewerClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(viewer, viewerSession));

        Assert.Equal(HttpStatusCode.Conflict, (await ownerClient.GetAsync("/api/graph/nodes")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.PutAsJsonAsync("/api/settings/graph", new GraphSettingsInput(true))).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await ownerClient.PutAsJsonAsync("/api/settings/graph", new GraphSettingsInput(true))).StatusCode);
        var status = await ownerClient.GetFromJsonAsync<JsonElement>("/api/graph/status");
        Assert.True(status.GetProperty("enabled").GetBoolean());
        Assert.True(status.GetProperty("nodes").GetInt32() > 0);
        Assert.True(await db.AuditLog.AnyAsync(a => a.Verb == "graph.enabled"));
        Assert.True(await db.AuditLog.AnyAsync(a => a.Verb == "graph.backfilled"));

        // The same event delivered twice, plus a second event, gives one edge with count 2.
        var at = DateTimeOffset.UtcNow.AddSeconds(-5);
        AgentEventDto Failed(string id) => new(id, at, "mail", EventTypes.MailAuthFailed, "info", "198.51.100.77",
            new() { ["user"] = "ops@graph.test" });
        foreach (var batch in new[] { new[] { Failed("graph-1") }, new[] { Failed("graph-1"), Failed("graph-2") } })
            (await agent.PostAsJsonAsync("/api/agent/events", new EventBatch("test", enrolled.ServerId, at, batch.ToList()))).EnsureSuccessStatusCode();
        GraphEdge? edge = null;
        for (var i = 0; i < 100 && edge?.Count != 2; i++)
        {
            await Task.Delay(100);
            edge = await db.GraphEdges.AsNoTracking().SingleOrDefaultAsync(e => e.Type == GraphTypes.Edges.AttackedBy);
        }
        Assert.Equal(2, edge?.Count);
        await Task.Delay(500);
        Assert.Equal(2, (await db.GraphEdges.AsNoTracking().SingleAsync(e => e.Type == GraphTypes.Edges.AttackedBy)).Count);

        var ownNodes = await viewerClient.GetFromJsonAsync<JsonElement>("/api/graph/nodes?type=Mailbox");
        Assert.Equal(["ops@graph.test"], ownNodes.EnumerateArray().Select(n => n.GetProperty("key").GetString()));
        var ops = ownNodes[0].GetProperty("id").GetGuid();
        var walk = await viewerClient.GetFromJsonAsync<JsonElement>($"/api/graph/nodes/{ops}/neighborhood?depth=6");
        var keys = walk.GetProperty("nodes").EnumerateArray().Select(n => n.GetProperty("node").GetProperty("key").GetString()).ToList();
        Assert.Contains("198.51.100.77", keys);
        Assert.DoesNotContain("sales@other.test", keys);
        var sales = (await db.GraphNodes.AsNoTracking().SingleAsync(n => n.Key == "sales@other.test")).Id;
        Assert.Equal(HttpStatusCode.NotFound, (await viewerClient.GetAsync($"/api/graph/nodes/{sales}/neighborhood")).StatusCode);
        var full = await ownerClient.GetFromJsonAsync<JsonElement>($"/api/graph/nodes/{ops}/neighborhood?depth=2");
        Assert.Contains("sales@other.test", full.GetProperty("nodes").EnumerateArray()
            .Select(n => n.GetProperty("node").GetProperty("key").GetString()));
    }
}
