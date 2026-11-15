using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Kella.Api.Auth;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Core.Graph;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Graph;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Testcontainers.PostgreSql;
using Xunit.Abstractions;

namespace Kella.Tests;

/// <summary>
/// G2.7 performance on a 50,000-node organization and G2.8 authorization through the restricted
/// runtime database role. Latencies are written to the test output for the roadmap evidence.
/// </summary>
public class GraphScalePostgresTests(ITestOutputHelper output)
{
    [Fact]
    public async Task Fifty_thousand_node_graph_meets_query_budget_and_runtime_role_isolation()
    {
        await using var postgres = new PostgreSqlBuilder("postgres:16-alpine").Build();
        await postgres.StartAsync();
        var connection = postgres.GetConnectionString();
        var options = new DbContextOptionsBuilder<KellaDbContext>().UseNpgsql(connection).Options;
        const string password = "graph-scale-password";
        var big = new Organization { Name = "Big host" };
        var small = new Organization { Name = "Small host" };
        foreach (var o in new[] { big, small }) o.Settings[GraphOptions.EnabledSetting] = "true";
        var tenant = new Tenant { OrganizationId = big.Id, Name = "Customer 0" };
        var admin = new User { OrganizationId = big.Id, Email = "admin@big.test", Name = "Admin", Role = UserRole.Owner };
        var viewer = new User { OrganizationId = big.Id, Email = "viewer@big.test", Name = "Viewer", Role = UserRole.Viewer, TenantAccessId = tenant.Id };
        var otherAdmin = new User { OrganizationId = small.Id, Email = "admin@small.test", Name = "Admin", Role = UserRole.Owner };
        foreach (var u in new[] { admin, otherAdmin }) u.TotpSecret = Kella.Core.Auth.Totp.GenerateSecret();
        foreach (var u in new[] { admin, viewer, otherAdmin })
            u.PasswordHash = new Microsoft.AspNetCore.Identity.PasswordHasher<User>().HashPassword(u, password);

        await using (var owner = new KellaDbContext(options, new OrgContext()))
        {
            await owner.Database.MigrateAsync();
            owner.AddRange(big, small, tenant, admin, viewer, otherAdmin);
            await owner.SaveChangesAsync();
            // 1,000 customers, 500 servers, 500 sending IPs and 48,000 mailboxes = 50,000 nodes; 144,500 edges.
            await using var seed = new NpgsqlConnection(connection);
            await seed.OpenAsync();
            await using var fill = new NpgsqlCommand($$"""
                CREATE FUNCTION pg_temp.id(k text) RETURNS uuid AS $$ SELECT md5(k)::uuid $$ LANGUAGE sql IMMUTABLE;
                INSERT INTO graph.graph_nodes ("Id","OrganizationId","Type","Key","Origin","TenantId","Properties","FirstSeen","LastSeen","CreatedAt","UpdatedAt")
                SELECT pg_temp.id('t'||i), '{{big.Id}}', 'Tenant', CASE WHEN i = 0 THEN '{{tenant.Id}}' ELSE pg_temp.id('tid'||i)::text END, 'inventory',
                       CASE WHEN i = 0 THEN '{{tenant.Id}}'::uuid ELSE pg_temp.id('tid'||i) END,
                       jsonb_build_object('name','Customer '||i)::text::jsonb, now(), now(), now(), now() FROM generate_series(0,999) i;
                INSERT INTO graph.graph_nodes ("Id","OrganizationId","Type","Key","Origin","Properties","FirstSeen","LastSeen","CreatedAt","UpdatedAt")
                SELECT pg_temp.id('s'||i), '{{big.Id}}', 'Server', pg_temp.id('sid'||i)::text, 'inventory',
                       jsonb_build_object('name','server-'||i), now(), now(), now(), now() FROM generate_series(0,499) i;
                INSERT INTO graph.graph_nodes ("Id","OrganizationId","Type","Key","Origin","Properties","FirstSeen","LastSeen","CreatedAt","UpdatedAt")
                SELECT pg_temp.id('i'||i), '{{big.Id}}', 'IpAddress', '10.0.'||(i/250)||'.'||(i%250), 'inventory', '{}'::jsonb, now(), now(), now(), now()
                FROM generate_series(0,499) i;
                INSERT INTO graph.graph_nodes ("Id","OrganizationId","Type","Key","Origin","TenantId","Properties","FirstSeen","LastSeen","CreatedAt","UpdatedAt")
                SELECT pg_temp.id('m'||i), '{{big.Id}}', 'Mailbox', 'user'||i||'@customer'||(i%1000)||'.test', 'inventory',
                       CASE WHEN i%1000 = 0 THEN '{{tenant.Id}}'::uuid ELSE pg_temp.id('tid'||(i%1000)) END,
                       jsonb_build_object('identifier','user'||i), now(), now(), now(), now() FROM generate_series(0,47999) i;
                INSERT INTO graph.graph_edges ("Id","OrganizationId","Type","FromId","ToId","Origin","TenantId","Count","FirstSeen","LastSeen","Properties","CreatedAt","UpdatedAt")
                SELECT gen_random_uuid(), '{{big.Id}}', e.type, pg_temp.id('m'||i), e.target, 'inventory',
                       CASE WHEN i%1000 = 0 THEN '{{tenant.Id}}'::uuid ELSE pg_temp.id('tid'||(i%1000)) END, 1, now(), now(), '{}'::jsonb, now(), now()
                FROM generate_series(0,47999) i
                CROSS JOIN LATERAL (VALUES ('hosted_on', pg_temp.id('s'||(i%500))), ('owned_by', pg_temp.id('t'||(i%1000))),
                                           ('sends_via_ip', pg_temp.id('i'||(i%500)))) e(type, target);
                INSERT INTO graph.graph_edges ("Id","OrganizationId","Type","FromId","ToId","Origin","Count","FirstSeen","LastSeen","Properties","CreatedAt","UpdatedAt")
                SELECT gen_random_uuid(), '{{big.Id}}', 'exposed_on', pg_temp.id('s'||i), pg_temp.id('i'||i), 'inventory', 1, now(), now(), '{}'::jsonb, now(), now()
                FROM generate_series(0,499) i;
                INSERT INTO graph.graph_state ("OrganizationId","BackfilledAt","ReconciledAt","NodeCount","EdgeCount") VALUES ('{{big.Id}}', now(), now(), 50000, 144500);
                INSERT INTO graph.graph_nodes ("Id","OrganizationId","Type","Key","Origin","Properties","FirstSeen","LastSeen","CreatedAt","UpdatedAt")
                VALUES (gen_random_uuid(), '{{small.Id}}', 'Mailbox', 'user0@customer0.test', 'inventory', '{}'::jsonb, now(), now(), now(), now());
                ANALYZE graph.graph_nodes; ANALYZE graph.graph_edges;
                """, seed);
            await fill.ExecuteNonQueryAsync();
        }

        var context = new OrgContext();
        context.Set(big.Id);
        await using (var db = new KellaDbContext(options, context))
        {
            var scope = new GraphQueryService.Scope(big.Id);
            var starts = await db.GraphNodes.Where(n => n.Type == GraphTypes.Nodes.Mailbox).OrderBy(n => n.Key).Take(20).Select(n => n.Id).ToListAsync();
            async Task<double> P95(Func<Guid, Task> query)
            {
                await query(starts[0]);
                var samples = new List<double>();
                foreach (var start in starts)
                {
                    var watch = Stopwatch.StartNew();
                    await query(start);
                    samples.Add(watch.Elapsed.TotalMilliseconds);
                }
                return samples.Order().ElementAt((int)Math.Ceiling(samples.Count * 0.95) - 1);
            }
            var neighborhood = await P95(id => new GraphQueryService(db).TraverseAsync(scope, id, 2, CancellationToken.None));
            var blast3 = await P95(id => new GraphAnalysis(db).BlastRadiusAsync(scope, id, 3, CancellationToken.None));
            var restricted = await P95(id => new GraphAnalysis(db).BlastRadiusAsync(scope with { TenantId = tenant.Id }, id, 6, CancellationToken.None));
            var watch = Stopwatch.StartNew();
            await GraphRollups.ComputeAsync(db, big.Id, DateTimeOffset.UtcNow, CancellationToken.None);
            await db.SaveChangesAsync();
            var rollups = watch.Elapsed.TotalMilliseconds;
            output.WriteLine($"50k nodes / 144.5k edges: neighborhood(depth 2) p95 {neighborhood:F0} ms; blast radius(depth 3) p95 {blast3:F0} ms; " +
                $"restricted blast radius(depth 6) p95 {restricted:F0} ms; full rollups {rollups:F0} ms");
            Assert.True(neighborhood < 2000, $"neighborhood p95 {neighborhood} ms");
            Assert.True(blast3 < 2000, $"blast radius p95 {blast3} ms");
            Assert.True(restricted < 2000, $"restricted blast radius p95 {restricted} ms");
            var shared = (await GraphRollups.ReadAsync<List<GraphAnalysis.SharedResource>>(db, big.Id, GraphRollups.Shared, CancellationToken.None)).Value!;
            Assert.All(shared.Where(r => r.Type == GraphTypes.Nodes.Server), r => Assert.Equal(2, r.Tenants)); // mailbox i: server i%500, customer i%1000
        }

        // G2.8 through the restricted runtime database role.
        await using (var ownerConnection = new NpgsqlConnection(connection))
        {
            await ownerConnection.OpenAsync();
            await using var setup = new NpgsqlCommand("""
                CREATE ROLE runtime_api LOGIN PASSWORD 'test-only' NOSUPERUSER NOBYPASSRLS;
                CREATE ROLE kella_runtime NOLOGIN;
                GRANT kella_runtime TO runtime_api;
                """, ownerConnection);
            await setup.ExecuteNonQueryAsync();
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            while (!File.Exists(Path.Combine(directory!.FullName, "deploy", "postgres-runtime-grants.sql"))) directory = directory.Parent;
            await using var grants = new NpgsqlCommand(await File.ReadAllTextAsync(Path.Combine(directory.FullName, "deploy", "postgres-runtime-grants.sql")), ownerConnection);
            await grants.ExecuteNonQueryAsync();
        }
        var runtime = new NpgsqlConnectionStringBuilder(connection) { Username = "runtime_api", Password = "test-only" }.ConnectionString;
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.UseSetting("ConnectionStrings:Postgres", runtime);
            builder.UseSetting("Nats:Url", "");
            builder.UseSetting("Kella:DevOrg:Enabled", "false");
            builder.UseSetting("Kella:RunPipelineInApi", "false");
            builder.UseSetting("Kella:Database:UseRestrictedRole", "true");
            builder.UseSetting("Kella:Jwt:SecureCookies", "false");
            builder.UseSetting("Kella:Commands:PrivateKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        });
        async Task<HttpClient> SignInAsync(User user)
        {
            var client = factory.CreateClient();
            client.DefaultRequestHeaders.Add("X-Kella-Request", "1");
            (await client.PostAsJsonAsync("/api/auth/login", new LoginRequest(user.Email, password,
                user.TotpSecret is null ? null : Kella.Core.Auth.Totp.Code(user.TotpSecret, DateTimeOffset.UtcNow)))).EnsureSuccessStatusCode();
            return client;
        }
        using var adminClient = await SignInAsync(admin);
        using var viewerClient = await SignInAsync(viewer);
        using var otherClient = await SignInAsync(otherAdmin);

        var capped = await adminClient.GetFromJsonAsync<JsonElement[]>("/api/graph/nodes?type=Mailbox");
        Assert.Equal(100, capped!.Length);
        var own = await viewerClient.GetFromJsonAsync<JsonElement[]>("/api/graph/nodes?type=Mailbox&search=customer0.test");
        Assert.Equal(48, own!.Length);
        Assert.All(own, n => Assert.Equal(tenant.Id, n.GetProperty("tenantId").GetGuid()));
        var foreignMailbox = capped.First(n => n.GetProperty("tenantId").GetGuid() != tenant.Id).GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.NotFound, (await viewerClient.GetAsync($"/api/graph/nodes/{foreignMailbox}/neighborhood")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await otherClient.GetAsync($"/api/graph/nodes/{foreignMailbox}/blast-radius")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.GetAsync("/api/graph/shared")).StatusCode);
        var blast = await viewerClient.GetFromJsonAsync<JsonElement>($"/api/graph/nodes/{own[0].GetProperty("id").GetGuid()}/blast-radius?depth=6");
        Assert.Equal(["Customer 0"], blast.GetProperty("tenants").EnumerateArray().Select(t => t.GetProperty("name").GetString()));
        var risk = await adminClient.GetFromJsonAsync<JsonElement>("/api/graph/risk?limit=500");
        Assert.Equal(200, risk.GetProperty("items").GetArrayLength());
        Assert.Equal(1500, risk.GetProperty("total").GetInt32());
        var otherNodes = await otherClient.GetFromJsonAsync<JsonElement[]>("/api/graph/nodes");
        Assert.Single(otherNodes!);
    }
}
