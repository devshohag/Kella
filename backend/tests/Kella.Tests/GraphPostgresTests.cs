using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Graph;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Graph;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Testcontainers.PostgreSql;

namespace Kella.Tests;

/// <summary>Graph foundation on PostgreSQL: migration, row-level security and query translation (G1.1, G1.7, G1.8).</summary>
public class GraphPostgresTests
{
    [Fact]
    public async Task Graph_tables_are_organization_isolated_and_queries_run_on_postgres()
    {
        await using var postgres = new PostgreSqlBuilder("postgres:16-alpine").Build();
        await postgres.StartAsync();
        var connection = postgres.GetConnectionString();
        var options = new DbContextOptionsBuilder<KellaDbContext>().UseNpgsql(connection).Options;
        var now = DateTimeOffset.UtcNow;
        var organizations = new List<(Guid Org, Guid Server)>();

        await using (var owner = new KellaDbContext(options, new OrgContext()))
        {
            await owner.Database.MigrateAsync();
            // Two organizations with identical IPs, mailbox names and attacker.
            for (var i = 0; i < 2; i++)
            {
                var organization = new Organization { Name = $"Graph {i}" };
                organization.Settings[GraphOptions.EnabledSetting] = "true";
                var tenant = new Tenant { OrganizationId = organization.Id, Name = "Customer" };
                var server = new Server { OrganizationId = organization.Id, Name = "mail", Status = ServerStatus.Online, PublicIp = "203.0.113.10" };
                organization.Settings[MailSendingAddress.Key(server.Id)] = "203.0.113.11";
                owner.AddRange(organization, tenant, server,
                    new Asset { OrganizationId = organization.Id, TenantId = tenant.Id, ServerId = server.Id, Kind = AssetKind.Mailbox, Identifier = "alice@example.test" });
                organizations.Add((organization.Id, server.Id));
            }
            await owner.SaveChangesAsync();
        }

        foreach (var (org, server) in organizations)
        {
            var context = new OrgContext();
            context.Set(org);
            await using var db = new KellaDbContext(options, context);
            await new GraphInventory(new GraphOptions()).ReconcileAsync(db, org, now, CancellationToken.None);
            await db.SaveChangesAsync();
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == org);
            var projector = new GraphEventProjector(new GraphOptions());
            for (var i = 0; i < 50; i++)
            {
                await projector.ProjectAsync(db, new KellaEvent
                {
                    OrganizationId = org, ServerId = server, Ts = now.AddSeconds(i), SourceIp = "198.51.100.7",
                    Module = "mail", Type = EventTypes.MailAuthFailed, Attrs = new() { ["user"] = "alice@example.test" },
                }, organization, CancellationToken.None);
                await db.SaveChangesAsync();
            }
        }

        var (first, _) = organizations[0];
        var (second, _) = organizations[1];
        {
            var context = new OrgContext();
            context.Set(first);
            await using var db = new KellaDbContext(options, context);
            var alice = await db.GraphNodes.SingleAsync(n => n.Key == "alice@example.test");
            var walk = (await new GraphQueryService(db).TraverseAsync(new GraphQueryService.Scope(first), alice.Id, 6, CancellationToken.None))!;
            Assert.All(walk.Nodes, n => Assert.Equal(first, n.OrganizationId));
            Assert.Contains(walk.Nodes, n => n.Type == GraphTypes.Nodes.AttackerIp);
            Assert.Equal(50, walk.Edges.Single(e => e.Type == GraphTypes.Edges.AttackedBy).Count);
            Assert.Equal(1, await db.GraphNodes.CountAsync(n => n.Type == GraphTypes.Nodes.AttackerIp));
        }

        // The runtime database role only ever sees and writes the organization set for the session.
        await using (var owner = new NpgsqlConnection(connection))
        {
            await owner.OpenAsync();
            await using var setup = new NpgsqlCommand("""
                CREATE ROLE kella_graph_runtime LOGIN PASSWORD 'test-only' NOSUPERUSER NOBYPASSRLS;
                GRANT USAGE ON SCHEMA graph TO kella_graph_runtime;
                GRANT SELECT, INSERT, UPDATE, DELETE ON graph.graph_nodes, graph.graph_edges, graph.graph_state TO kella_graph_runtime;
                """, owner);
            await setup.ExecuteNonQueryAsync();
        }
        var runtime = new NpgsqlConnectionStringBuilder(connection) { Username = "kella_graph_runtime", Password = "test-only" }.ConnectionString;
        await using (var conn = new NpgsqlConnection(runtime))
        {
            await conn.OpenAsync();
            async Task<long> Count(string sql)
            {
                await using var command = new NpgsqlCommand(sql, conn);
                return (long)(await command.ExecuteScalarAsync())!;
            }
            Assert.Equal(0, await Count("SELECT count(*) FROM graph.graph_nodes"));
            await using (var set = new NpgsqlCommand($"SELECT set_config('kella.organization_id', '{first}', false)", conn))
                await set.ExecuteNonQueryAsync();
            var visible = await Count("SELECT count(*) FROM graph.graph_nodes");
            Assert.True(visible > 0);
            Assert.Equal(visible, await Count($"SELECT count(*) FROM graph.graph_nodes WHERE \"OrganizationId\" = '{first}'"));
            Assert.Equal(0, await Count($"SELECT count(*) FROM graph.graph_edges WHERE \"OrganizationId\" = '{second}'"));
            await using var foreign = new NpgsqlCommand($$"""
                INSERT INTO graph.graph_nodes ("Id", "OrganizationId", "Type", "Key", "Origin", "Properties", "FirstSeen", "LastSeen", "CreatedAt", "UpdatedAt")
                VALUES (gen_random_uuid(), '{{second}}', 'IpAddress', '192.0.2.1', 'events', '{}'::text::jsonb, now(), now(), now(), now())
                """, conn);
            await Assert.ThrowsAsync<PostgresException>(() => foreign.ExecuteNonQueryAsync());
        }
    }
}
