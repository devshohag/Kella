using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using DotNet.Testcontainers.Builders;
using Kella.Api.Auth;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Testcontainers.PostgreSql;

namespace Kella.Tests;

public sealed class OwnershipPostgresTests
{
    [Fact]
    public async Task Migration_preserves_mappings_and_enforces_organization_ownership()
    {
        await using var postgres = new PostgreSqlBuilder("postgres:16-alpine").Build();
        await postgres.StartAsync();
        var connection = postgres.GetConnectionString();
        var options = new DbContextOptionsBuilder<KellaDbContext>().UseNpgsql(connection).Options;
        var first = new Organization { Name = "First" };
        var second = new Organization { Name = "Second" };
        var server = new Server { OrganizationId = first.Id, Name = "Existing server" };
        var foreignServer = new Server { OrganizationId = second.Id, Name = "Other server" };
        var tenant = new Tenant { OrganizationId = first.Id, Name = "Existing customer" };
        var foreignTenant = new Tenant { OrganizationId = second.Id, Name = "Other customer" };
        var legacyId = Guid.NewGuid();
        var viewer = new User { OrganizationId = first.Id, Name = "Viewer", Email = "runtime@test.local", Role = UserRole.Viewer };
        var responder = new User { OrganizationId = first.Id, Name = "Responder", Email = "telegram@test.local", Role = UserRole.Responder, TelegramChatId = "42" };
        const string webhookSecret = "runtime-webhook-test";
        const string password = "runtime-test-password";
        const string enrollment = "runtime-test-enrollment";
        viewer.PasswordHash = new Microsoft.AspNetCore.Identity.PasswordHasher<User>().HashPassword(viewer, password);
        await using (var oldDb = new KellaDbContext(options, new OrgContext()))
        {
            await oldDb.GetService<IMigrator>().MigrateAsync("20261113013038_AddOrganizationDisabledAt");
            oldDb.AddRange(first, second, server, foreignServer, tenant, foreignTenant);
            await oldDb.SaveChangesAsync();
            await oldDb.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO assets ("Id", "OrganizationId", "TenantId", "ServerId", "Kind", "Identifier", "Meta", "CreatedAt", "UpdatedAt")
                VALUES ({legacyId}, {first.Id}, {tenant.Id}, {server.Id}, 2, 'existing.example', jsonb_build_object(), now(), now())
                """);
        }

        await using (var ownerDb = new KellaDbContext(options, new OrgContext()))
        {
            await ownerDb.Database.MigrateAsync();
            ownerDb.Users.AddRange(viewer, responder);
            var oldServer = await ownerDb.Servers.IgnoreQueryFilters().SingleAsync(s => s.Id == server.Id);
            oldServer.Status = ServerStatus.Online;
            oldServer.LastSeenAt = DateTimeOffset.UtcNow.AddHours(-1);
            ownerDb.EnrollmentKeys.Add(new EnrollmentKey
            {
                OrganizationId = first.Id, KeyHash = Kella.Infrastructure.Security.Tokens.Hash(enrollment),
                UsesLeft = 1, ExpiresAt = DateTimeOffset.UtcNow.AddHours(1),
            });
            await ownerDb.SaveChangesAsync();
            await ownerDb.Database.ExecuteSqlRawAsync("""
                CREATE ROLE runtime_api LOGIN PASSWORD 'test-only' NOSUPERUSER NOBYPASSRLS;
                CREATE ROLE kella_runtime NOLOGIN;
                GRANT kella_runtime TO runtime_api;
                """);
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "deploy", "postgres-runtime-grants.sql")))
                directory = directory.Parent;
            Assert.NotNull(directory);
            await ownerDb.Database.ExecuteSqlRawAsync(await File.ReadAllTextAsync(
                Path.Combine(directory.FullName, "deploy", "postgres-runtime-grants.sql")));
        }

        var runtimeConnection = new NpgsqlConnectionStringBuilder(connection)
        {
            Username = "runtime_api", Password = "test-only", MaxPoolSize = 1,
        }.ConnectionString;
        EnrollResponse credentials;
        using var runtimeTemplate = new WebApplicationFactory<Program>();
        void ConfigureRuntime(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Development");
            builder.UseSetting("ConnectionStrings:Postgres", runtimeConnection);
            builder.UseSetting("Nats:Url", "");
            builder.UseSetting("Kella:DevOrg:Enabled", "false");
            builder.UseSetting("Kella:RunPipelineInApi", "false");
            builder.UseSetting("Kella:Database:UseRestrictedRole", "true");
            builder.UseSetting("Kella:Jwt:SecureCookies", "false");
            builder.UseSetting("Kella:Telegram:WebhookSecretToken", webhookSecret);
            builder.UseSetting("Kella:Commands:PrivateKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        }
        using (var runtimeFactory = runtimeTemplate.WithWebHostBuilder(ConfigureRuntime))
        using (var runtimeClient = runtimeFactory.CreateClient())
        {
            runtimeClient.DefaultRequestHeaders.Add("X-Kella-Request", "1");
            Assert.Equal(HttpStatusCode.Unauthorized, (await runtimeClient.PostAsJsonAsync("/api/auth/login",
                new LoginRequest("unknown@test.local", password, null))).StatusCode);
            (await runtimeClient.PostAsJsonAsync("/api/auth/login", new LoginRequest(viewer.Email, password, null))).EnsureSuccessStatusCode();
            Assert.Equal(viewer.Id, (await runtimeClient.GetFromJsonAsync<AuthUserDto>("/api/auth/me"))!.Id);
            Assert.Equal(server.Id, Assert.Single((await runtimeClient.GetFromJsonAsync<ServerListItem[]>("/api/servers"))!).Id);
            using var agent = runtimeFactory.CreateClient();
            var enrolled = await agent.PostAsJsonAsync("/api/agent/enroll",
                new EnrollRequest(enrollment, "runtime-agent", "linux", 2, 1024, null, "test"));
            enrolled.EnsureSuccessStatusCode();
            credentials = (await enrolled.Content.ReadFromJsonAsync<EnrollResponse>())!;
            agent.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", credentials.AgentToken);
            (await agent.GetAsync("/api/agent/commands")).EnsureSuccessStatusCode();
            var now = DateTimeOffset.UtcNow;
            var batch = new EventBatch("test", credentials.ServerId, now,
                [new AgentEventDto("persist-before-publish", now, "server", "server.heartbeat", "info", null, [])]);
            (await agent.PostAsJsonAsync("/api/agent/events", batch)).EnsureSuccessStatusCode();
            Assert.Equal(HttpStatusCode.Forbidden, (await runtimeClient.GetAsync("/api/processing")).StatusCode);
            await using (var before = new KellaDbContext(options, new OrgContext()))
            {
                Assert.Single(await before.Events.IgnoreQueryFilters().Where(e => e.ServerId == credentials.ServerId).ToListAsync());
                Assert.Null((await before.EventReceipts.IgnoreQueryFilters().SingleAsync()).PublishedAt);
            }

            var monitor = ActivatorUtilities.CreateInstance<ServerHealthMonitor>(runtimeFactory.Services);
            Assert.Equal(1, await monitor.CheckOnceAsync(CancellationToken.None));
            Assert.Equal(0, await monitor.CheckOnceAsync(CancellationToken.None));
            var incident = Assert.Single((await runtimeClient.GetFromJsonAsync<IncidentListItem[]>("/api/incidents"))!);

            using var webhook = runtimeFactory.CreateClient();
            var reply = new { update_id = 1, message = new
            {
                chat = new { id = 42 },
                text = "ack",
                reply_to_message = new { text = incident.Number },
            } };
            Assert.Equal(HttpStatusCode.Unauthorized, (await webhook.PostAsJsonAsync("/api/hooks/telegram", reply)).StatusCode);
            webhook.DefaultRequestHeaders.Add("X-Telegram-Bot-Api-Secret-Token", webhookSecret);
            (await webhook.PostAsJsonAsync("/api/hooks/telegram", reply)).EnsureSuccessStatusCode();
            (await webhook.PostAsJsonAsync("/api/hooks/telegram", reply)).EnsureSuccessStatusCode();

            await using var verification = new KellaDbContext(options, new OrgContext());
            var acknowledged = await verification.Incidents.IgnoreQueryFilters().SingleAsync(i => i.Id == incident.Id);
            Assert.Equal(first.Id, acknowledged.OrganizationId);
            Assert.Equal($"telegram:{responder.Email}", acknowledged.AcknowledgedBy);
            Assert.Equal(1, await verification.TelegramUpdates.CountAsync());
        }

        using (var restarted = runtimeTemplate.WithWebHostBuilder(ConfigureRuntime))
        {
            var publisher = ActivatorUtilities.CreateInstance<EventReceiptPublisher>(restarted.Services);
            await publisher.PublishPendingAsync(CancellationToken.None);
            await using var after = new KellaDbContext(options, new OrgContext());
            Assert.NotNull((await after.EventReceipts.IgnoreQueryFilters().SingleAsync()).PublishedAt);
        }

        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.UseSetting("ConnectionStrings:Postgres", connection);
            builder.UseSetting("Nats:Url", "");
            builder.UseSetting("Kella:DevOrg:Enabled", "false");
            builder.UseSetting("Kella:RunPipelineInApi", "false");
            builder.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
            builder.UseSetting("Kella:Commands:PrivateKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        });
        using var client = factory.CreateClient();
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var tokens = scope.ServiceProvider.GetRequiredService<AuthTokens>();
        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        json.Converters.Add(new JsonStringEnumConverter());
        async Task SignInAsync(Guid organization, UserRole role = UserRole.Owner)
        {
            var user = new User { OrganizationId = organization, Name = "Owner", Email = $"owner-{Guid.NewGuid():N}@test.local", Role = role };
            var session = tokens.CreateSession(user);
            db.AddRange(user, session);
            await db.SaveChangesAsync();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(user, session));
        }

        await SignInAsync(second.Id);
        var foreignResponse = await client.PostAsJsonAsync("/api/workspaces", new WorkspaceInput("Private"));
        foreignResponse.EnsureSuccessStatusCode();
        var foreignWorkspace = (await foreignResponse.Content.ReadFromJsonAsync<Workspace>())!;
        Assert.Empty((await client.GetFromJsonAsync<Asset[]>("/api/assets", json))!);
        Assert.Equal(HttpStatusCode.NotFound, (await client.PutAsJsonAsync($"/api/assets/{legacyId}",
            new AssetInput(foreignServer.Id, "Site", "other.example"))).StatusCode);

        await SignInAsync(first.Id);
        using (var processing = JsonDocument.Parse(await client.GetStringAsync("/api/processing")))
            Assert.Equal(1, processing.RootElement.GetProperty("awaitingProcessing").GetInt32());
        Assert.Empty((await client.GetFromJsonAsync<Workspace[]>("/api/workspaces"))!);
        var legacy = Assert.Single((await client.GetFromJsonAsync<Asset[]>("/api/assets", json))!);
        Assert.Equal(legacyId, legacy.Id);
        Assert.Equal(tenant.Id, legacy.TenantId);
        Assert.Equal(server.Id, legacy.ServerId);
        Assert.Null(legacy.WorkspaceId);
        var workspaceResponse = await client.PostAsJsonAsync("/api/workspaces", new WorkspaceInput("Operations"));
        workspaceResponse.EnsureSuccessStatusCode();
        var workspace = (await workspaceResponse.Content.ReadFromJsonAsync<Workspace>())!;
        var mapping = new AssetInput(server.Id, "Site", "direct.example", WorkspaceId: workspace.Id);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/assets", mapping with { WorkspaceId = foreignWorkspace.Id })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/assets", mapping with { ServerId = foreignServer.Id })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsJsonAsync("/api/assets", mapping with { TenantId = foreignTenant.Id })).StatusCode);
        var created = await client.PostAsJsonAsync("/api/assets", mapping);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var direct = (await created.Content.ReadFromJsonAsync<Asset>(json))!;
        Assert.Null(direct.TenantId);
        Assert.Equal(workspace.Id, direct.WorkspaceId);
        var evt = new KellaEvent { OrganizationId = first.Id, ServerId = server.Id, Module = "web", Type = "web.request", Attrs = new() { ["site"] = "direct.example" } };
        EventAttribution.Apply(evt, [direct]);
        Assert.Equal(direct.Id, evt.AssetId);
        Assert.Null(evt.TenantId);
        Assert.Equal(workspace.Id, evt.WorkspaceId);
        var updated = await client.PutAsJsonAsync($"/api/assets/{direct.Id}", mapping with { TenantId = tenant.Id });
        updated.EnsureSuccessStatusCode();
        Assert.Equal(direct.Id, (await updated.Content.ReadFromJsonAsync<Asset>(json))!.Id);
        var legacyRoute = await client.PostAsJsonAsync($"/api/tenants/{tenant.Id}/assets", new AssetInput(server.Id, "Site", "legacy-route.example"));
        Assert.Equal(HttpStatusCode.Created, legacyRoute.StatusCode);
        Assert.Equal(tenant.Id, (await legacyRoute.Content.ReadFromJsonAsync<Asset>(json))!.TenantId);
        await SignInAsync(first.Id, UserRole.Viewer);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/assets", mapping)).StatusCode);

        db.Assets.Add(new Asset { OrganizationId = first.Id, ServerId = server.Id, WorkspaceId = foreignWorkspace.Id, Kind = AssetKind.Site, Identifier = "invalid.example" });
        var failure = await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
        Assert.Equal(PostgresErrorCodes.ForeignKeyViolation, Assert.IsType<PostgresException>(failure.InnerException).SqlState);

        var replayStart = DateTimeOffset.UtcNow.AddMinutes(-1);
        await using (var history = new KellaDbContext(options, new OrgContext()))
        {
            for (var i = 0; i < 19; i++)
            {
                var at = replayStart.AddSeconds(i);
                var historicalEvent = new KellaEvent
                {
                    OrganizationId = first.Id, ServerId = credentials.ServerId, Ts = at,
                    Module = Modules.Server, Type = EventTypes.SshAuthFailed, SourceIp = "192.0.2.42",
                };
                history.Events.Add(historicalEvent);
                history.EventReceipts.Add(new EventReceipt
                {
                    Id = historicalEvent.Id, OrganizationId = first.Id, EventTs = at, ReceivedAt = at,
                    SchemaVersion = 1, PublishedAt = at, ProcessedAt = at,
                });
            }
            await history.SaveChangesAsync();
        }

        using var replayHost = runtimeTemplate.WithWebHostBuilder(builder =>
        {
            ConfigureRuntime(builder);
            builder.UseSetting("Kella:RunPipelineInApi", "true");
        });
        using var replayAgent = replayHost.CreateClient();
        replayAgent.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", credentials.AgentToken);
        Assert.Empty((await replayAgent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands?wait=1"))!);
        await using var outcome = new KellaDbContext(options, new OrgContext());
        await outcome.Database.ExecuteSqlRawAsync("""
            ALTER TABLE event_receipts ADD CONSTRAINT test_receipt_failure
            CHECK ("ProcessedAt" IS NULL) NOT VALID;
            """);
        var newEventAt = DateTimeOffset.UtcNow;
        (await replayAgent.PostAsJsonAsync("/api/agent/events", new EventBatch("test", credentials.ServerId, newEventAt,
            [new AgentEventDto("after-restart", newEventAt, Modules.Server, EventTypes.SshAuthFailed, "info", "192.0.2.42", [])])))
            .EnsureSuccessStatusCode();
        var command = Assert.Single((await replayAgent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands?wait=10"))!);
        Assert.Equal("block_ip", command.Kind);
        Assert.Equal("192.0.2.42", command.Params["ip"]);
        var receipt = await outcome.EventReceipts.IgnoreQueryFilters()
            .SingleAsync(r => r.EventTs >= newEventAt.AddMilliseconds(-1));
        Assert.Null(receipt.ProcessedAt);
        await outcome.Database.ExecuteSqlRawAsync("ALTER TABLE event_receipts DROP CONSTRAINT test_receipt_failure");
        var recovered = false;
        for (var attempt = 0; attempt < 40 && !recovered; attempt++)
        {
            recovered = await outcome.EventReceipts.IgnoreQueryFilters().AnyAsync(r => r.Id == receipt.Id && r.ProcessedAt != null);
            if (!recovered) await Task.Delay(250);
        }
        Assert.True(recovered);
        Assert.Single(await outcome.Findings.IgnoreQueryFilters().Where(f => f.RuleCode == "ssh.bruteforce").ToListAsync());
        Assert.Single(await outcome.Actions.IgnoreQueryFilters().Where(a => a.ServerId == credentials.ServerId).ToListAsync());

        await using var broker = new ContainerBuilder("nats:2.10-alpine")
            .WithCommand("-js", "-sd", "/data")
            .WithPortBinding(4222, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilMessageIsLogged("Server is ready"))
            .Build();
        await broker.StartAsync();
        var stale = await outcome.EventReceipts.IgnoreQueryFilters().SingleAsync(r => r.ProcessedAt == null);
        stale.PublishedAt = DateTimeOffset.UtcNow.AddMinutes(-11);
        await outcome.SaveChangesAsync();

        using var durableHost = runtimeTemplate.WithWebHostBuilder(builder =>
        {
            ConfigureRuntime(builder);
            builder.UseSetting("Nats:Url", $"nats://{broker.Hostname}:{broker.GetMappedPublicPort(4222)}");
            builder.UseSetting("Kella:RunPipelineInApi", "true");
        });
        using var operatorClient = durableHost.CreateClient();
        async Task SetOperatorAsync(Guid organizationId, UserRole role)
        {
            var user = new User { OrganizationId = organizationId, Name = "Replay operator", Email = $"{Guid.NewGuid():N}@test.local", Role = role };
            var auth = durableHost.Services.GetRequiredService<AuthTokens>();
            var session = auth.CreateSession(user);
            outcome.AddRange(user, session);
            await outcome.SaveChangesAsync();
            operatorClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth.CreateAccessToken(user, session));
        }

        var replayPath = $"/api/processing/{stale.Id}/replay";
        await SetOperatorAsync(first.Id, UserRole.Viewer);
        Assert.Equal(HttpStatusCode.Forbidden, (await operatorClient.PostAsync(replayPath, null)).StatusCode);
        await SetOperatorAsync(second.Id, UserRole.Owner);
        Assert.Equal(HttpStatusCode.NotFound, (await operatorClient.PostAsync(replayPath, null)).StatusCode);
        await SetOperatorAsync(first.Id, UserRole.Owner);
        Assert.Equal(HttpStatusCode.Accepted, (await operatorClient.PostAsync(replayPath, null)).StatusCode);
        using var replayTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        while (!await outcome.EventReceipts.IgnoreQueryFilters().AnyAsync(r => r.Id == stale.Id && r.ProcessedAt != null, replayTimeout.Token))
            await Task.Delay(100, replayTimeout.Token);
        Assert.Equal(HttpStatusCode.Conflict, (await operatorClient.PostAsync(replayPath, null)).StatusCode);
        Assert.Equal(1, await outcome.AuditLog.IgnoreQueryFilters().CountAsync(a =>
            a.OrganizationId == first.Id && a.Verb == "event.replay_requested" && a.Target == $"event:{stale.Id}"));
    }
}
