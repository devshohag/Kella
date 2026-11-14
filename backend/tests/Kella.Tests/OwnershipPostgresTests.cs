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
            oldDb.AddRange(first, second, tenant, foreignTenant);
            await oldDb.SaveChangesAsync();
            foreach (var existing in new[] { server, foreignServer })
                await oldDb.Database.ExecuteSqlInterpolatedAsync($"""
                    INSERT INTO servers ("Id", "OrganizationId", "Name", "Hostname", "Os", "CpuCount", "RamMb",
                        "AgentVersion", "KeyHash", "Status", "Detected", "Guards", "CreatedAt", "UpdatedAt")
                    VALUES ({existing.Id}, {existing.OrganizationId}, {existing.Name}, '', '', 0, 0,
                        '', '', 0, '[]'::jsonb, ARRAY[]::text[], now(), now())
                    """);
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
            oldServer.LastHeartbeatAt = oldServer.LastSeenAt;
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
            agent.DefaultRequestHeaders.Add("X-Kella-Command-Version", "2");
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
        db.ChangeTracker.Clear();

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
        replayAgent.DefaultRequestHeaders.Add("X-Kella-Command-Version", "2");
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

        // The next stage uses JetStream exclusively. A still-running in-process
        // publisher could otherwise consume its receipts from the shared database.
        replayHost.Dispose();
        await using var broker = new ContainerBuilder("nats:2.10-alpine")
            .WithCommand("-js", "-sd", "/data")
            .WithPortBinding(4222, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilMessageIsLogged("Server is ready"))
            .Build();
        await broker.StartAsync();
        var stale = await outcome.EventReceipts.IgnoreQueryFilters().SingleAsync(r => r.ProcessedAt == null);
        stale.PublishedAt = DateTimeOffset.UtcNow.AddMinutes(-11);
        await outcome.SaveChangesAsync();

        void ConfigureDurable(IWebHostBuilder builder)
        {
            ConfigureRuntime(builder);
            builder.UseSetting("Nats:Url", $"nats://{broker.Hostname}:{broker.GetMappedPublicPort(4222)}");
            builder.UseSetting("Kella:RunPipelineInApi", "true");
            builder.UseSetting("Nats:AckWaitSeconds", "5");
        }
        using var durableHost = runtimeTemplate.WithWebHostBuilder(ConfigureDurable);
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

        const string redeliveryIp = "192.0.2.43";
        var sentAt = DateTimeOffset.FromUnixTimeMilliseconds(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        var events = Enumerable.Range(0, 10).Select(i => new AgentEventDto($"redelivery-{i}",
            sentAt.AddMilliseconds(i), Modules.Server, EventTypes.SshAuthFailed, "info", redeliveryIp, [])).ToList();
        // Seed the first nine as processed before starting a fresh worker, so the database
        // fault affects only the threshold-crossing event.
        durableHost.Dispose();
        foreach (var input in events.Take(9))
        {
            var historical = new KellaEvent
            {
                OrganizationId = first.Id, ServerId = credentials.ServerId, Ts = input.Ts,
                Module = input.Module, Type = input.Type, SourceIp = input.SourceIp,
            };
            outcome.Events.Add(historical);
            outcome.EventReceipts.Add(new EventReceipt
            {
                Id = historical.Id, OrganizationId = first.Id, EventTs = input.Ts,
                ReceivedAt = input.Ts, SchemaVersion = 1, PublishedAt = input.Ts, ProcessedAt = input.Ts,
            });
        }
        await outcome.SaveChangesAsync();
        await outcome.Database.ExecuteSqlRawAsync("""
            ALTER TABLE event_receipts ADD CONSTRAINT test_restart_failure
            CHECK ("ProcessedAt" IS NULL) NOT VALID;
            """);
        Guid redeliveryId;
        var trigger = events[^1];
        using (var interrupted = runtimeTemplate.WithWebHostBuilder(ConfigureDurable))
        {
            using var agent = interrupted.CreateClient();
            agent.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", credentials.AgentToken);
            agent.DefaultRequestHeaders.Add("X-Kella-Command-Version", "2");
            (await agent.PostAsJsonAsync("/api/agent/events",
                new EventBatch("test", credentials.ServerId, sentAt, [trigger]))).EnsureSuccessStatusCode();
            using var commandTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            while (!await outcome.AgentCommands.AnyAsync(c =>
                c.ServerId == credentials.ServerId && c.Status == "queued", commandTimeout.Token))
                await Task.Delay(250, commandTimeout.Token);
            var queued = Assert.Single((await agent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands", commandTimeout.Token))!);
            Assert.Equal(redeliveryIp, queued.Params["ip"]);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var pending = await outcome.EventReceipts.IgnoreQueryFilters().AsNoTracking().SingleAsync(
                r => r.EventTs == trigger.Ts, timeout.Token);
            redeliveryId = pending.Id;
            Assert.Null(pending.ProcessedAt);
            while (!await outcome.EventReceipts.IgnoreQueryFilters().AnyAsync(r => r.Id == redeliveryId && r.PublishedAt != null, timeout.Token))
                await Task.Delay(100, timeout.Token);
        }
        await outcome.Database.ExecuteSqlRawAsync("ALTER TABLE event_receipts DROP CONSTRAINT test_restart_failure");
        using var replacement = runtimeTemplate.WithWebHostBuilder(ConfigureDurable);
        using var replacementAgent = replacement.CreateClient();
        using var recoveryTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        while (!await outcome.EventReceipts.IgnoreQueryFilters().AnyAsync(r => r.Id == redeliveryId && r.ProcessedAt != null, recoveryTimeout.Token))
            await Task.Delay(100, recoveryTimeout.Token);
        Assert.Equal(2, await outcome.Findings.IgnoreQueryFilters().CountAsync(f => f.RuleCode == "ssh.bruteforce"));
        Assert.Equal(2, await outcome.Actions.IgnoreQueryFilters().CountAsync(a => a.ServerId == credentials.ServerId));

        var credentialPath = $"/api/servers/{credentials.ServerId}/credential";
        using var policyClient = replacement.CreateClient();
        const string policyPath = "/api/settings/actions";
        await SignInAsync(first.Id, UserRole.Responder);
        policyClient.DefaultRequestHeaders.Authorization = client.DefaultRequestHeaders.Authorization;
        Assert.Equal(HttpStatusCode.Forbidden, (await policyClient.PutAsJsonAsync(policyPath, new ActionPauseInput(true))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync(credentialPath + "/rotate", null)).StatusCode);
        await SignInAsync(second.Id);
        Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsync(credentialPath + "/rotate", null)).StatusCode);
        await SignInAsync(first.Id);
        policyClient.DefaultRequestHeaders.Authorization = client.DefaultRequestHeaders.Authorization;
        var rulePath = $"/api/settings/actions/rules/ssh.bruteforce?workspaceId={workspace.Id}";
        const string allowlistPath = "/api/settings/actions/ip-allowlist";
        Assert.Equal(HttpStatusCode.BadRequest, (await policyClient.PutAsJsonAsync(allowlistPath,
            new IpAllowlistInput(["invalid"]))).StatusCode);
        (await policyClient.PutAsJsonAsync(allowlistPath, new IpAllowlistInput(["198.51.100.0/24", "2001:db8::1"]))).EnsureSuccessStatusCode();
        var savedAllowlist = await policyClient.GetFromJsonAsync<IpAllowlistInput>(allowlistPath);
        Assert.Equal(new[] { "198.51.100.0/24", "2001:db8::1/128" }, savedAllowlist!.Entries);
        Assert.Equal(HttpStatusCode.NotFound, (await policyClient.PutAsJsonAsync(
            $"/api/settings/actions/rules/ssh.bruteforce?workspaceId={foreignWorkspace.Id}", new RulePolicyInput("enforce"))).StatusCode);
        using (var defaults = JsonDocument.Parse(await policyClient.GetStringAsync($"/api/settings/actions/rules?workspaceId={workspace.Id}")))
            Assert.All(defaults.RootElement.EnumerateArray(), rule => Assert.Equal("alert-only", rule.GetProperty("effectiveMode").GetString()));
        (await policyClient.PutAsJsonAsync(rulePath, new RulePolicyInput("enforce"))).EnsureSuccessStatusCode();
        using (var updatedRules = JsonDocument.Parse(await policyClient.GetStringAsync($"/api/settings/actions/rules?workspaceId={workspace.Id}")))
            Assert.Equal("enforce", updatedRules.RootElement.EnumerateArray().Single(r => r.GetProperty("code").GetString() == "ssh.bruteforce")
                .GetProperty("effectiveMode").GetString());
        var customerPath = $"/api/settings/actions/rules/ssh.bruteforce?tenantId={tenant.Id}";
        Assert.Equal(HttpStatusCode.NotFound, (await policyClient.PutAsJsonAsync(
            $"/api/settings/actions/rules/ssh.bruteforce?tenantId={foreignTenant.Id}", new RulePolicyInput("enforce"))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await policyClient.PutAsJsonAsync(
            $"{customerPath}&workspaceId={workspace.Id}", new RulePolicyInput("enforce"))).StatusCode);
        (await policyClient.PutAsJsonAsync(customerPath, new RulePolicyInput("enforce"))).EnsureSuccessStatusCode();
        using (var customerRules = JsonDocument.Parse(await policyClient.GetStringAsync($"/api/settings/actions/rules?tenantId={tenant.Id}")))
            Assert.Equal("enforce", customerRules.RootElement.EnumerateArray().Single(r => r.GetProperty("code").GetString() == "ssh.bruteforce")
                .GetProperty("effectiveMode").GetString());
        Assert.Equal(2, await outcome.AuditLog.IgnoreQueryFilters().CountAsync(a =>
            a.OrganizationId == first.Id && a.Verb == "rule.policy_updated"));
        (await policyClient.PutAsJsonAsync(policyPath, new ActionPauseInput(true))).EnsureSuccessStatusCode();
        Assert.True((await policyClient.GetFromJsonAsync<ActionPauseInput>(policyPath))?.Paused);
        var pendingAction = new KellaAction
        {
            OrganizationId = first.Id, ServerId = credentials.ServerId, Kind = "hold_sender",
            Mode = ActionMode.Approval, Status = ActionStatus.PendingApproval,
            Params = new() { ["sender"] = "test@example.com" },
        };
        outcome.Actions.Add(pendingAction);
        await outcome.SaveChangesAsync();
        var approvePath = $"/api/actions/{pendingAction.Id}/approve";
        Assert.Equal(HttpStatusCode.Conflict, (await policyClient.PostAsync(approvePath, null)).StatusCode);
        (await policyClient.PutAsJsonAsync(policyPath, new ActionPauseInput(false))).EnsureSuccessStatusCode();
        (await policyClient.PostAsync(approvePath, null)).EnsureSuccessStatusCode();
        replacementAgent.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", credentials.AgentToken);
        replacementAgent.DefaultRequestHeaders.Add("X-Kella-Command-Version", "2");
        (await policyClient.PutAsJsonAsync(policyPath, new ActionPauseInput(true))).EnsureSuccessStatusCode();
        Assert.Empty((await replacementAgent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands"))!);
        var diagnosticPath = $"/api/servers/{credentials.ServerId}/diagnostics";
        Assert.Equal(HttpStatusCode.BadRequest, (await policyClient.PostAsJsonAsync(diagnosticPath,
            new DiagnosticRequest("unknown"))).StatusCode);
        var diagnostic = await policyClient.PostAsJsonAsync(diagnosticPath, new DiagnosticRequest("mail-log"));
        Assert.Equal(HttpStatusCode.Accepted, diagnostic.StatusCode);
        using var diagnosticBody = JsonDocument.Parse(await diagnostic.Content.ReadAsStringAsync());
        var diagnosticId = diagnosticBody.RootElement.GetProperty("id").GetGuid();
        var check = Assert.Single((await replacementAgent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands"))!);
        Assert.Equal("run_check", check.Kind);
        Assert.Equal(diagnosticId, check.ActionId);
        Assert.Equal("mail-log", check.Params["name"]);
        (await replacementAgent.PostAsJsonAsync($"/api/agent/commands/{check.Id}/ack",
            new CommandAck(true, "permission-denied"))).EnsureSuccessStatusCode();
        using var diagnosticResult = JsonDocument.Parse(await policyClient.GetStringAsync($"{diagnosticPath}/{diagnosticId}"));
        Assert.Equal("permission-denied", diagnosticResult.RootElement.GetProperty("output").GetString());
        (await policyClient.PutAsJsonAsync(policyPath, new ActionPauseInput(false))).EnsureSuccessStatusCode();
        Assert.Contains((await replacementAgent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands"))!,
            command => command.ActionId == pendingAction.Id);
        Assert.Equal(4, await outcome.AuditLog.IgnoreQueryFilters().CountAsync(a =>
            a.OrganizationId == first.Id && (a.Verb == "actions.paused" || a.Verb == "actions.resumed")));
        var rotation = await client.PostAsync(credentialPath + "/rotate", null);
        rotation.EnsureSuccessStatusCode();
        Assert.True(rotation.Headers.CacheControl?.NoStore);
        var rotated = (await rotation.Content.ReadFromJsonAsync<EnrollResponse>())!;
        Assert.Equal(credentials.ServerId, rotated.ServerId);
        replacementAgent.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", credentials.AgentToken);
        Assert.Equal(HttpStatusCode.Unauthorized, (await replacementAgent.GetAsync("/api/agent/commands")).StatusCode);
        replacementAgent.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", rotated.AgentToken);
        (await replacementAgent.GetAsync("/api/agent/commands")).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync(credentialPath + "/revoke", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await replacementAgent.GetAsync("/api/agent/commands")).StatusCode);
        Assert.Equal(2, await outcome.AuditLog.IgnoreQueryFilters().CountAsync(a =>
            a.OrganizationId == first.Id && a.Target == $"server:{credentials.ServerId}" &&
            (a.Verb == "agent.credential_rotated" || a.Verb == "agent.credential_revoked")));
    }
}
