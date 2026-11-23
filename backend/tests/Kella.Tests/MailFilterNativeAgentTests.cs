using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text.Json;
using Kella.Api;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Kella.Tests;

/// <summary>Actual Go agent, loopback HTTP filter, API ingestion, dashboard approval and signed command acknowledgement.</summary>
public class MailFilterNativeAgentTests
{
    [Fact]
    public async Task Native_agent_delivers_filter_metadata_and_executes_only_approved_revision_pinned_controls()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(6));
        var ct = timeout.Token;
        var directory = Path.Combine(Path.GetTempPath(), "kella-filter-native-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        Process? agent = null;
        try
        {
            var repo = new DirectoryInfo(AppContext.BaseDirectory);
            while (repo is not null && !Directory.Exists(Path.Combine(repo.FullName, "agent"))) repo = repo.Parent;
            Assert.NotNull(repo);
            var binary = Path.Combine(directory, OperatingSystem.IsWindows() ? "kella-agent.exe" : "kella-agent");
            var buildInfo = new ProcessStartInfo("go")
            {
                WorkingDirectory = Path.Combine(repo.FullName, "agent"), RedirectStandardError = true, RedirectStandardOutput = true,
                UseShellExecute = false, CreateNoWindow = true,
            };
            foreach (var argument in new[] { "build", "-o", binary, "./cmd/kella-agent" }) buildInfo.ArgumentList.Add(argument);
            buildInfo.Environment["CGO_ENABLED"] = "0";
            buildInfo.Environment.Remove("GOOS");
            buildInfo.Environment.Remove("GOARCH");
            using (var build = Process.Start(buildInfo)!)
            {
                var stderr = build.StandardError.ReadToEndAsync(ct);
                var stdout = build.StandardOutput.ReadToEndAsync(ct);
                await build.WaitForExitAsync(ct);
                Assert.True(build.ExitCode == 0, await stderr);
                await stdout;
            }

            using var factory = MailFilterTests.Factory();
            factory.UseKestrel(options => options.Listen(IPAddress.Loopback, FreePort()));
            factory.StartServer();
            using var agentClient = factory.CreateClient();
            var enroll = await agentClient.PostAsJsonAsync("/api/agent/enroll", new EnrollRequest(
                DatabaseSeeder.DevEnrollmentKey, "native-mail-filter", OperatingSystem.IsWindows() ? "windows" : "linux", 2, 2048, null, "test"), ct);
            enroll.EnsureSuccessStatusCode();
            var identity = (await enroll.Content.ReadFromJsonAsync<EnrollResponse>(ct))!;
            Guid org;
            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
                org = (await db.Servers.IgnoreQueryFilters().SingleAsync(s => s.Id == identity.ServerId, ct)).OrganizationId;
                scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org);
                db.Assets.Add(new Asset { OrganizationId = org, ServerId = identity.ServerId,
                    Kind = AssetKind.Mailbox, Identifier = "alice@example.test" });
                await db.SaveChangesAsync(ct);
            }
            using var admin = await MailFilterTests.UserClient(factory, org, UserRole.Owner);
            var revision = "r1";
            var policyVersion = "p1";
            var applied = 0;
            var received = new HashSet<string>();
            var gate = new object();
            var filterBuilder = WebApplication.CreateSlimBuilder();
            filterBuilder.WebHost.UseUrls("http://127.0.0.1:0");
            await using var provider = filterBuilder.Build();
            provider.Use(async (context, next) =>
            {
                if (context.Request.Headers.Authorization != "Bearer native-fixture-secret") { context.Response.StatusCode = 401; return; }
                await next();
            });
            provider.MapGet("/v1/kella/status", () =>
            {
                lock (gate) return Results.Json(new { schema = 1, adapter = "fixture", status = "available",
                    capabilities = new[] { "verdicts", "quarantine", "release", "policy" }, policyVersion,
                    spamThreshold = policyVersion == "p1" ? 5 : 6, rejectThreshold = policyVersion == "p1" ? 12 : 13 });
            });
            Dictionary<string, string> Record()
            {
                var row = MailFilterTests.Verdict();
                row["revision"] = revision;
                if (revision == "r2") row["state"] = "released";
                return row;
            }
            provider.MapGet("/v1/kella/events", (string? cursor) =>
            {
                lock (gate)
                {
                    var current = revision;
                    object[] events = cursor == current ? [] :
                        [new { id = "native-" + current, ts = DateTimeOffset.UtcNow, module = "mail", type = EventTypes.MailFilterVerdict, severity = "info", attrs = Record() }];
                    return Results.Json(new { schema = 1, nextCursor = current, events });
                }
            });
            provider.MapGet("/v1/kella/messages/{id}", (string id, string recipient) =>
            {
                lock (gate) return id == "m1" && recipient == "alice@example.test" ? Results.Json(Record()) : Results.NotFound();
            });
            provider.MapPost("/v1/kella/commands", async (HttpContext context) =>
            {
                using var body = await JsonDocument.ParseAsync(context.Request.Body, cancellationToken: ct);
                var command = body.RootElement;
                var id = command.GetProperty("id").GetString()!;
                var kind = command.GetProperty("kind").GetString();
                lock (gate)
                {
                    if (context.Request.Headers["Idempotency-Key"] != id) return Results.BadRequest();
                    if (!received.Contains(id))
                    {
                        if (context.Request.Headers.IfMatch != "\"" + (kind == "release_filter_message" ? revision : policyVersion) + "\"")
                            return Results.Conflict();
                        if (kind == "release_filter_message")
                        {
                            if (command.GetProperty("params").GetProperty("recipient").GetString() != "alice@example.test") return Results.BadRequest();
                            revision = "r2";
                        }
                        else if (kind == "update_filter_policy") policyVersion = "p2";
                        else return Results.BadRequest();
                        applied++;
                        received.Add(id);
                    }
                    return Results.Json(new { schema = 1, commandId = id, applied = true });
                }
            });
            await provider.StartAsync(ct);
            var tokenPath = Path.Combine(directory, "token");
            await File.WriteAllTextAsync(tokenPath, $"{identity.ServerId} {identity.AgentToken} {identity.CommandPublicKey}", ct);
            var configPath = Path.Combine(directory, "agent.yaml");
            await File.WriteAllTextAsync(configPath, JsonSerializer.Serialize(new
            {
                cloudUrl = agentClient.BaseAddress!.ToString().TrimEnd('/'), tokenPath, statePath = Path.Combine(directory, "state"),
                heartbeatInterval = "2s", flushInterval = "200ms", logs = new { auth = "", mail = "" },
                actions = new { dryRun = false, requireSigned = true },
                mailFilter = new { endpoint = provider.Urls.Single(), adapter = "fixture", tokenEnv = "KELLA_FILTER_NATIVE_TOKEN", allowControls = true },
            }), ct);
            var start = new ProcessStartInfo(binary) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            start.ArgumentList.Add("--config"); start.ArgumentList.Add(configPath);
            start.Environment["KELLA_FILTER_NATIVE_TOKEN"] = "native-fixture-secret";
            agent = Process.Start(start)!;
            var errors = agent.StandardError.ReadToEndAsync(ct);
            var output = agent.StandardOutput.ReadToEndAsync(ct);
            JsonElement state = default;
            await Wait(async () =>
            {
                Assert.False(agent.HasExited, "The native mail filter agent stopped.");
                state = await admin.GetFromJsonAsync<JsonElement>("/api/mail-security", ct);
                return state.GetProperty("messages").GetArrayLength() == 1 && state.GetProperty("filters").GetArrayLength() == 1;
            }, ct);
            lock (gate) Assert.Equal(0, applied);
            var messageId = state.GetProperty("messages")[0].GetProperty("id").GetGuid();
            var response = await admin.PostAsync($"/api/mail-security/messages/{messageId}/release", null, ct);
            response.EnsureSuccessStatusCode();
            var action = (await response.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty("id").GetGuid();
            (await admin.PostAsJsonAsync($"/api/actions/{action}/approve", new { confirmDestructive = true }, ct)).EnsureSuccessStatusCode();
            await Wait(async () =>
            {
                using var scope = factory.Services.CreateScope();
                scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org);
                return await scope.ServiceProvider.GetRequiredService<KellaDbContext>().Actions.AsNoTracking().AnyAsync(a =>
                    a.Id == action && a.Status == ActionStatus.Succeeded, ct);
            }, ct);
            lock (gate) Assert.Equal(1, applied);
            var statusId = state.GetProperty("filters")[0].GetProperty("id").GetGuid();
            response = await admin.PostAsJsonAsync($"/api/mail-security/filters/{statusId}/policy", new MailFilterPolicyInput("p1", 6, 13), ct);
            response.EnsureSuccessStatusCode();
            var policyAction = (await response.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty("id").GetGuid();
            (await admin.PostAsJsonAsync($"/api/actions/{policyAction}/approve", new { confirmDestructive = true }, ct)).EnsureSuccessStatusCode();
            await Wait(async () =>
            {
                using var scope = factory.Services.CreateScope();
                scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org);
                return await scope.ServiceProvider.GetRequiredService<KellaDbContext>().Actions.AsNoTracking().AnyAsync(a =>
                    a.Id == policyAction && a.Status == ActionStatus.Succeeded, ct);
            }, ct);
            lock (gate) Assert.Equal(2, applied);
            // The next poll reports the provider-confirmed release and updated policy.
            await Wait(async () =>
            {
                state = await admin.GetFromJsonAsync<JsonElement>("/api/mail-security", ct);
                return state.GetProperty("messages")[0].GetProperty("attrs").GetProperty("state").GetString() == "released" &&
                    state.GetProperty("filters")[0].GetProperty("attrs").GetProperty("policyVersion").GetString() == "p2";
            }, ct);
            await provider.StopAsync(ct);
            agent.Kill(entireProcessTree: true);
            await agent.WaitForExitAsync(ct);
            await errors; await output;
        }
        finally
        {
            if (agent is { HasExited: false }) agent.Kill(entireProcessTree: true);
            agent?.Dispose();
            Directory.Delete(directory, recursive: true);
        }
    }

    private static async Task Wait(Func<Task<bool>> check, CancellationToken ct)
    {
        while (!await check()) await Task.Delay(500, ct);
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}
