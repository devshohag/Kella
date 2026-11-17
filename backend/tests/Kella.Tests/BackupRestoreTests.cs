using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using Testcontainers.PostgreSql;

namespace Kella.Tests;

public sealed class BackupRestoreTests
{
    [Fact]
    public async Task Restored_postgres_snapshot_migrates_and_preserves_the_event_journal_and_command_queue()
    {
        await using var postgres = new PostgreSqlBuilder("postgres:16-alpine").Build();
        await postgres.StartAsync();
        var source = new NpgsqlConnectionStringBuilder(postgres.GetConnectionString());
        var owner = source.Username ?? throw new InvalidOperationException("The fixture database username is missing.");
        var database = source.Database ?? throw new InvalidOperationException("The fixture database name is missing.");
        var org = new Organization { Name = "Restore fixture" };
        var server = new Server { OrganizationId = org.Id, Name = "Restore server" };
        var context = new OrgContext();
        context.Set(org.Id);
        var submitted = DateTimeOffset.UtcNow;
        var evt = new KellaEvent
        {
            OrganizationId = org.Id, ServerId = server.Id, Ts = submitted,
            Module = "server", Type = EventTypes.ServerHeartbeat,
        };
        var incident = new Incident { OrganizationId = org.Id, ServerId = server.Id, Title = "Queued command fixture",
            Type = "server", Number = 1 };
        var action = new KellaAction
        {
            OrganizationId = org.Id, ServerId = server.Id, IncidentId = incident.Id,
            Kind = "run_check", Status = ActionStatus.Queued,
        };
        await using (var db = Database(source.ConnectionString))
        {
            await db.GetService<IMigrator>().MigrateAsync("20261116055536_IncidentAnalysisJobs");
            db.AddRange(org, server, evt, incident, action,
                new EventReceipt { OrganizationId = org.Id, Id = evt.Id, EventTs = evt.Ts, ReceivedAt = submitted,
                    SchemaVersion = 1, PublishedAt = submitted },
                new AgentCommand { ServerId = server.Id, ActionId = action.Id, Status = "queued" });
            await db.SaveChangesAsync();
        }

        await ExecuteAsync("pg_dump", "-U", owner, "--format=custom", "--no-owner", "--no-privileges", "-f", "/tmp/kella-drill.dump", database);
        const string target = "kella_restore_fixture";
        await ExecuteAsync("createdb", "-U", owner, target);
        await ExecuteAsync("pg_restore", "-U", owner, "--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges",
            "--dbname", target, "/tmp/kella-drill.dump");

        var restored = new NpgsqlConnectionStringBuilder(source.ConnectionString) { Database = target };
        await using var recovery = Database(restored.ConnectionString);
        await recovery.Database.MigrateAsync();
        Assert.Empty(await recovery.Database.GetPendingMigrationsAsync());
        Assert.Single(await recovery.Events.ToListAsync());
        Assert.Equal(evt.Id, (await recovery.EventReceipts.SingleAsync()).Id);
        Assert.Null((await recovery.EventReceipts.SingleAsync()).ProcessedAt);
        Assert.Equal(action.Id, (await recovery.AgentCommands.SingleAsync()).ActionId);
        Assert.Empty(await recovery.ReportSummaryDeliveries.ToListAsync());

        KellaDbContext Database(string cs) => new(new DbContextOptionsBuilder<KellaDbContext>().UseNpgsql(cs).Options, context);
        async Task ExecuteAsync(params string[] args)
        {
            var result = await postgres.ExecAsync(args);
            Assert.True(result.ExitCode == 0, result.Stderr);
        }
    }
}
