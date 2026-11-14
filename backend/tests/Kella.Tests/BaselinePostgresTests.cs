using System;
using System.Linq;
using System.Threading.Tasks;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Testcontainers.PostgreSql;
using Xunit;

namespace Kella.Tests;

/// <summary>
/// Runs the production baseline aggregation SQL against a real Postgres instance so that
/// timezone-dependent EXTRACT() behaviour is exercised (SPEC §9).
/// </summary>
public class BaselinePostgresTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _postgres = new PostgreSqlBuilder("postgres:16-alpine")
        .Build();

    public Task InitializeAsync() => _postgres.StartAsync();

    public Task DisposeAsync() => _postgres.DisposeAsync().AsTask();

    [Fact]
    public async Task Web_baseline_reads_only_the_same_asset_customer_and_utc_hour()
    {
        var options = new DbContextOptionsBuilder<KellaDbContext>().UseNpgsql(_postgres.GetConnectionString()).Options;
        var org = new OrgContext();
        var organizationId = Guid.NewGuid();
        var site = Guid.NewGuid();
        var server = Guid.NewGuid();
        var customer = Guid.NewGuid();
        var at = new DateTimeOffset(2026, 11, 14, 12, 10, 0, TimeSpan.Zero);
        org.Set(organizationId);
        await using var db = new KellaDbContext(options, org);
        await db.Database.EnsureCreatedAsync();
        var evt = Sample(at, site, customer, "999");
        db.Events.AddRange(Sample(at.AddDays(-1), site, customer, "10"), Sample(at.AddDays(-7), site, customer, "20"),
            Sample(at.AddDays(-1), Guid.NewGuid(), customer, "30"), Sample(at.AddDays(-1), site, Guid.NewGuid(), "40"),
            Sample(at.AddDays(-1).AddHours(-1), site, customer, "50"), evt);
        await db.SaveChangesAsync();
        var history = await RuleEngineService.ReadWebHistoryAsync(db, evt, default);
        Assert.Equal(new[] { 10, 20 }, history.Select(sample => sample.Requests).Order());

        KellaEvent Sample(DateTimeOffset timestamp, Guid asset, Guid tenant, string rpm) => new()
        {
            OrganizationId = organizationId, ServerId = server, AssetId = asset, TenantId = tenant,
            Ts = timestamp, Module = "web", Type = EventTypes.WebRequestSummary, Attrs = new() { ["rpm"] = rpm }
        };
    }

    [Fact]
    public async Task Runtime_role_denies_unscoped_and_foreign_rows_on_reused_connections()
    {
        var ownerOptions = new DbContextOptionsBuilder<KellaDbContext>()
            .UseNpgsql(_postgres.GetConnectionString()).Options;
        await using var owner = new KellaDbContext(ownerOptions, new NullOrgContext());
        await owner.Database.MigrateAsync();
        await owner.Database.ExecuteSqlRawAsync("""
            CREATE ROLE test_runtime LOGIN PASSWORD 'test-only' NOSUPERUSER NOBYPASSRLS;
            GRANT USAGE ON SCHEMA public TO test_runtime;
            GRANT SELECT, INSERT ON workspaces TO test_runtime;
            """);
        var first = new Workspace { OrganizationId = Guid.NewGuid(), Name = "First" };
        var second = new Workspace { OrganizationId = Guid.NewGuid(), Name = "Second" };
        owner.Workspaces.AddRange(first, second);
        await owner.SaveChangesAsync();

        var connection = new NpgsqlConnectionStringBuilder(_postgres.GetConnectionString())
        {
            Username = "test_runtime", Password = "test-only", MaxPoolSize = 1,
        }.ConnectionString;
        KellaDbContext Runtime(Guid? organization)
        {
            var context = new OrgContext();
            if (organization is Guid id) context.Set(id);
            var options = new DbContextOptionsBuilder<KellaDbContext>().UseNpgsql(connection)
                .AddInterceptors(new OrganizationConnectionInterceptor(context)).Options;
            return new KellaDbContext(options, context);
        }

        await using (var db = Runtime(first.OrganizationId))
        {
            Assert.Equal(first.Id, (await db.Workspaces.IgnoreQueryFilters().SingleAsync()).Id);
            db.Workspaces.Add(new Workspace { OrganizationId = second.OrganizationId, Name = "Rejected" });
            var failure = await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, Assert.IsType<PostgresException>(failure.InnerException).SqlState);
        }
        await using (var db = Runtime(null))
            Assert.Empty(await db.Workspaces.IgnoreQueryFilters().ToListAsync());
        await using (var db = Runtime(second.OrganizationId))
            Assert.Equal(second.Id, (await db.Workspaces.IgnoreQueryFilters().SingleAsync()).Id);
    }

    [Fact]
    public async Task BucketAggregationSql_computes_hour_of_week_in_utc_with_non_utc_session_timezone()
    {
        // Force every connection used by the test to a non-UTC session timezone. Without
        // AT TIME ZONE 'UTC' the SQL would compute Monday 04:30 instead of Sunday 22:30 UTC.
        var connectionString = new NpgsqlConnectionStringBuilder(_postgres.GetConnectionString())
        {
            Options = "-c TimeZone=Asia/Dhaka",
        }.ConnectionString;

        var options = new DbContextOptionsBuilder<KellaDbContext>()
            .UseNpgsql(connectionString)
            .Options;

        using var db = new KellaDbContext(options, new NullOrgContext());
        await db.Database.EnsureCreatedAsync();

        var org = new Organization { Name = "Baseline Postgres Org" };
        var server = new Server { OrganizationId = org.Id, Name = "pg-baseline-srv" };
        var ts = new DateTimeOffset(2026, 11, 8, 22, 30, 0, TimeSpan.Zero); // Sunday 22:30 UTC

        db.Organizations.Add(org);
        db.Servers.Add(server);
        db.Events.Add(new KellaEvent
        {
            OrganizationId = org.Id,
            ServerId = server.Id,
            Ts = ts,
            Module = Modules.Mail,
            Type = EventTypes.MailMessageQueued,
            Attrs = new()
            {
                ["sender"] = "sender@example.com",
                ["authenticated"] = "true",
            },
        });
        db.Events.Add(new KellaEvent
        {
            OrganizationId = Guid.NewGuid(),
            ServerId = server.Id,
            Ts = ts,
            Module = Modules.Mail,
            Type = EventTypes.MailMessageQueued,
            Attrs = new() { ["sender"] = "sender@example.com", ["authenticated"] = "true" },
        });
        await db.SaveChangesAsync();

        var rows = await db.Database
            .SqlQueryRaw<SenderBucketRow>(BaselineWriterService.BucketAggregationSql, ts.AddDays(-1), org.Id)
            .ToListAsync();

        var row = Assert.Single(rows);
        Assert.Equal(org.Id, row.OrganizationId);
        Assert.Equal(1, row.Count);
        Assert.Equal(166, row.HourOfWeek); // Sunday = 6, 6 * 24 + 22
        Assert.Equal(ts.ToUnixTimeSeconds() / 600, row.BucketId);
        Assert.Equal("sender@example.com", row.Sender);
    }

    private sealed class NullOrgContext : Kella.Core.IOrgContext
    {
        public Guid? OrganizationId => null;
    }
}
