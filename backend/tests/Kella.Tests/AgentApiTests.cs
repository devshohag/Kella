using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Kella.Api;
using Kella.Api.Auth;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Core.Actions;
using Kella.Core.Events;
using Kella.Core.Rules;
using Kella.Infrastructure.Pipeline;
using System.Text.Json;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

public class AgentApiTests(WebApplicationFactory<Program> factory) : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly WebApplicationFactory<Program> _factory = factory.WithWebHostBuilder(b =>
    {
        b.UseEnvironment("Development");
        b.UseSetting("ConnectionStrings:Postgres", ""); // in-memory database
        b.UseSetting("Kella:RunPipelineInApi", "true");
        b.UseSetting("Kella:Monitoring:CheckIntervalSeconds", "3600");
        b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
        b.UseSetting("Kella:Jwt:SecureCookies", "false");
        b.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
        b.UseSetting("Kella:Commands:PrivateKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="); // 32 zero bytes as base64 for testing only
    });

    private async Task<(HttpClient client, EnrollResponse enrolled)> EnrollAsync(string os = "Ubuntu 24.04")
    {
        var client = _factory.CreateClient();
        var res = await client.PostAsJsonAsync("/api/agent/enroll",
            new EnrollRequest(DatabaseSeeder.DevEnrollmentKey, $"test-{Guid.NewGuid():N}", os, 4, 8192, "203.0.113.10", "0.1.0"));
        res.EnsureSuccessStatusCode();
        var enrolled = (await res.Content.ReadFromJsonAsync<EnrollResponse>())!;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", enrolled.AgentToken);
        client.DefaultRequestHeaders.Add("X-Kella-Command-Version", "2");
        return (client, enrolled);
    }

    [Fact]
    public async Task Infrastructure_sources_reach_owned_inventory_findings_and_approved_actions()
    {
        var (host, local) = await EnrollAsync();
        var (operatorClient, cluster) = await EnrollAsync("kubernetes");
        using var dashboard = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var source = await db.Servers.IgnoreQueryFilters().AsNoTracking().SingleAsync(s => s.Id == cluster.ServerId);
        var org = source.OrganizationId;
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org);
        var database = new Asset { OrganizationId = org, ServerId = local.ServerId, Kind = AssetKind.Database, Identifier = "tenantdb" };
        var docker = new Asset { OrganizationId = org, ServerId = local.ServerId, Kind = AssetKind.Container, Identifier = "fixture" };
        var workload = new Asset { OrganizationId = org, ServerId = cluster.ServerId, Kind = AssetKind.Container, Identifier = "default/deployment/example-deployment" };
        var user = new User { OrganizationId = org, Email = $"infra-{Guid.NewGuid():N}@example.test", Name = "Infrastructure admin", Role = UserRole.Admin };
        var tokens = scope.ServiceProvider.GetRequiredService<AuthTokens>();
        var session = tokens.CreateSession(user);
        db.AddRange(database, docker, workload, user, session);
        await db.SaveChangesAsync();
        dashboard.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(user, session));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(50));
        var ct = timeout.Token;
        using var hostFacts = await host.PutAsJsonAsync("/api/agent/facts", new FactsRequest(["Docker"], ["container"],
            new() { ["executor.container_control"] = "available" }), ct);
        using var clusterFacts = await operatorClient.PutAsJsonAsync("/api/agent/facts", new FactsRequest(["Kubernetes"], ["kubernetes"],
            new() { ["platform.kubernetes"] = "available", ["executor.rollout_control"] = "available" }), ct);
        hostFacts.EnsureSuccessStatusCode();
        clusterFacts.EnsureSuccessStatusCode();
        var now = DateTimeOffset.UtcNow.AddSeconds(-1);
        var dockerId = new string('b', 64);
        var deploymentId = Guid.NewGuid().ToString("D");
        var baseContainer = new Dictionary<string, string> { ["container"] = docker.Identifier, ["uid"] = dockerId };
        var baseWorkload = new Dictionary<string, string> { ["cluster"] = source.Hostname, ["namespace"] = "default",
            ["workload"] = workload.Identifier, ["kind"] = "deployment", ["name"] = "example-deployment" };
        var deploy = Observation("deployment", EventTypes.KubernetesInventory, new(baseWorkload) { ["uid"] = deploymentId, ["paused"] = "false", ["privileged"] = "true", ["responseEnabled"] = "true" });
        using var invalidPlatform = await host.PostAsJsonAsync("/api/agent/events", new EventBatch("test", local.ServerId, now, [deploy], Platform: "linux"), ct);
        Assert.Equal(HttpStatusCode.BadRequest, invalidPlatform.StatusCode);
        using var invalidCluster = await operatorClient.PostAsJsonAsync("/api/agent/events", new EventBatch("test", cluster.ServerId, now,
            [Observation("wrong-cluster", EventTypes.KubernetesInventory, new(baseWorkload) { ["cluster"] = "different", ["uid"] = deploymentId })], Platform: "kubernetes"), ct);
        Assert.Equal(HttpStatusCode.BadRequest, invalidCluster.StatusCode);
        using var upload = await host.PostAsJsonAsync("/api/agent/events", new EventBatch("test", local.ServerId, now,
        [
            Observation("health", EventTypes.DatabaseHealth, new() { ["database"] = database.Identifier, ["engine"] = "postgresql",
                ["status"] = "available", ["authSource"] = "postgresql-log", ["connections"] = "1", ["exposure"] = "all-interfaces", ["tls"] = "off" }),
            Observation("auth", EventTypes.DatabaseAuthFailed, new() { ["database"] = database.Identifier, ["engine"] = "postgresql", ["failures"] = "10" }),
            Observation("docker", EventTypes.DockerInventory, new(baseContainer) { ["state"] = "running", ["health"] = "healthy", ["privileged"] = "true", ["responseEnabled"] = "true" }),
            Observation("scan", EventTypes.DockerVulnerability, new(baseContainer) { ["digest"] = $"alpine@sha256:{new string('a', 64)}",
                ["advisory"] = "CVE-2025-1000", ["package"] = "fixture", ["installed"] = "1.0", ["fixed"] = "1.1", ["risk"] = "high" }),
            Observation("runtime", EventTypes.DockerRuntime, new(baseContainer) { ["engine"] = "falco", ["rule"] = "Fixture runtime alert", ["risk"] = "critical" }),
        ], Platform: "linux"), ct);
        upload.EnsureSuccessStatusCode();
        using var clusterUpload = await operatorClient.PostAsJsonAsync("/api/agent/events", new EventBatch("test", cluster.ServerId, now,
        [
            deploy,
            Observation("kube-runtime", EventTypes.KubernetesRuntime, new(baseWorkload) { ["kind"] = "pod", ["name"] = "fixture-pod",
                ["workload"] = "default/pod/fixture-pod", ["engine"] = "falco", ["rule"] = "Fixture workload runtime alert", ["risk"] = "warning" }),
        ], Platform: "kubernetes"), ct);
        clusterUpload.EnsureSuccessStatusCode();
        while (await db.Incidents.CountAsync(i => i.ServerId == local.ServerId || i.ServerId == cluster.ServerId, ct) < 7)
            await Task.Delay(30, ct);
        foreach (var (asset, module) in new[] { (database, "database"), (docker, "container"), (workload, "kubernetes") })
        {
            var view = await dashboard.GetFromJsonAsync<JsonElement>($"/api/guards/infrastructure/{module}/{asset.ServerId}", ct);
            Assert.Equal(asset.Id, Assert.Single(view.GetProperty("inventory").EnumerateArray()).GetProperty("assetId").GetGuid());
        }
        await ApplyAsync(host, docker.Id, dockerId, ActionKinds.PauseContainer, ActionKinds.ResumeContainer);
        await ApplyAsync(operatorClient, workload.Id, deploymentId, ActionKinds.PauseRollout, ActionKinds.ResumeRollout);

        AgentEventDto Observation(string id, string type, Dictionary<string, string> attrs) =>
            new(id, now, type[..type.IndexOf('.')], type, "info", null, attrs);

        async Task ApplyAsync(HttpClient agent, Guid asset, string uid, string pause, string resume)
        {
            using var request = await dashboard.PostAsync($"/api/guards/infrastructure/assets/{asset}/pause", null, ct);
            request.EnsureSuccessStatusCode();
            var id = (await request.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: ct)).GetProperty("id").GetGuid();
            await ApproveAsync(id, pause);
            using var requestResume = await dashboard.PostAsync($"/api/guards/infrastructure/actions/{id}/resume", null, ct);
            requestResume.EnsureSuccessStatusCode();
            await ApproveAsync((await requestResume.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: ct)).GetProperty("id").GetGuid(), resume);
            Assert.Equal(ActionStatus.Reverted, (await db.Actions.AsNoTracking().SingleAsync(a => a.Id == id, ct)).Status);

            async Task ApproveAsync(Guid action, string kind)
            {
                Assert.Empty((await agent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands", ct))!);
                using var approval = await dashboard.PostAsync($"/api/actions/{action}/approve", null, ct);
                Assert.Equal(HttpStatusCode.NoContent, approval.StatusCode);
                var command = Assert.Single((await agent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands", ct))!);
                Assert.Equal(kind, command.Kind);
                Assert.Equal(uid, command.Params["uid"]);
                Assert.Equal(id.ToString("D"), command.Params["controlId"]);
                using var ack = await agent.PostAsJsonAsync($"/api/agent/commands/{command.Id}/ack", new CommandAck(true, "fixture verified"), ct);
                Assert.Equal(HttpStatusCode.NoContent, ack.StatusCode);
            }
        }
    }

    [Fact]
    public async Task Windows_activity_reaches_dashboard_and_scoped_approved_firewall_commands()
    {
        var (agent, enrolled) = await EnrollAsync("Windows 10.0.26100");
        using var dashboard = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var orgId = await db.Servers.IgnoreQueryFilters().Where(s => s.Id == enrolled.ServerId).Select(s => s.OrganizationId).SingleAsync();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
        var user = new User { OrganizationId = orgId, Email = $"windows-{Guid.NewGuid():N}@example.test", Name = "Windows admin", Role = UserRole.Admin };
        var tokens = scope.ServiceProvider.GetRequiredService<AuthTokens>();
        var session = tokens.CreateSession(user);
        db.AddRange(user, session);
        await db.SaveChangesAsync();
        dashboard.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(user, session));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = timeout.Token;
        using var facts = await agent.PutAsJsonAsync("/api/agent/facts", new FactsRequest(["Windows"], ["server"],
            new() { ["platform.windows"] = "available", ["version.windows"] = "10.0.26100", ["executor.windows_rdp_firewall"] = "available" }), ct);
        facts.EnsureSuccessStatusCode();
        var at = DateTimeOffset.UtcNow.AddMinutes(-1);
        var events = Enumerable.Range(0, 8).Select(i => new AgentEventDto($"failure-{i}", at.AddSeconds(i), Modules.Server,
            EventTypes.WindowsRdpFailed, "info", "198.51.100.12", new() { ["eventId"] = "4625" })).ToList();
        events.Add(new AgentEventDto("defender", at, Modules.Server, EventTypes.WindowsMalware, "info", null,
            new() { ["eventId"] = "1116", ["status"] = "detected", ["threatId"] = "123" }));
        events.Add(new AgentEventDto("quarantined", at, Modules.Server, EventTypes.WindowsMalware, "info", null,
            new() { ["eventId"] = "1117", ["status"] = "quarantined", ["threatId"] = "123" }));
        events.Add(new AgentEventDto("file", at, Modules.Server, EventTypes.FileChanged, "info", null,
            new() { ["path"] = @"C:\Fixture\tracked.ini", ["change"] = "modified", ["previousMode"] = "-rw-rw-rw-", ["mode"] = "-rw-rw-rw-" }));
        using var upload = await agent.PostAsJsonAsync("/api/agent/events", new EventBatch("test", enrolled.ServerId, at, events, Platform: "windows"), ct);
        upload.EnsureSuccessStatusCode();
        var activity = await dashboard.GetFromJsonAsync<JsonElement[]>($"/api/servers/{enrolled.ServerId}/windows-activity", ct);
        Assert.Equal(10, activity!.Length);
        Assert.Contains(activity, e => e.GetProperty("attrs").TryGetProperty("status", out var value) && value.GetString() == "quarantined");
        var fileChanges = await dashboard.GetFromJsonAsync<FileChangeItem[]>($"/api/servers/{enrolled.ServerId}/file-changes", ct);
        Assert.Equal(@"C:\Fixture\tracked.ini", Assert.Single(fileChanges!).Path);
        while (!await db.Actions.AnyAsync(a => a.ServerId == enrolled.ServerId && a.Kind == ActionKinds.BlockIp, ct))
            await Task.Delay(25, ct);
        var action = await db.Actions.AsNoTracking().SingleAsync(a => a.ServerId == enrolled.ServerId && a.Kind == ActionKinds.BlockIp, ct);
        Assert.Equal(ActionStatus.PendingApproval, action.Status);
        Assert.Empty((await agent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands", ct))!);
        using var approved = await dashboard.PostAsync($"/api/actions/{action.Id}/approve", null, ct);
        Assert.Equal(HttpStatusCode.NoContent, approved.StatusCode);
        var block = Assert.Single((await agent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands", ct))!);
        Assert.Equal("windows-rdp", block.Params["scope"]);
        Assert.Equal("900", block.Params["ttlSec"]);
        using var ack = await agent.PostAsJsonAsync($"/api/agent/commands/{block.Id}/ack", new CommandAck(true, "Scoped filter applied"), ct);
        Assert.Equal(HttpStatusCode.NoContent, ack.StatusCode);
        using var release = await dashboard.PostAsync($"/api/actions/{action.Id}/revert", null, ct);
        release.EnsureSuccessStatusCode();
        var unblock = Assert.Single((await agent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands", ct))!);
        Assert.Equal(ActionKinds.UnblockIp, unblock.Kind);
        using var undo = await agent.PostAsJsonAsync($"/api/agent/commands/{unblock.Id}/ack", new CommandAck(true, "Scoped filter removed"), ct);
        Assert.Equal(HttpStatusCode.NoContent, undo.StatusCode);
        Assert.Equal(ActionStatus.Reverted, (await db.Actions.AsNoTracking().SingleAsync(a => a.Id == action.Id, ct)).Status);
    }

    [Fact]
    public async Task Voice_events_reach_exact_trunk_incidents_and_approved_restore()
    {
        var (agent, enrolled) = await EnrollAsync();
        using var dashboard = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var orgId = await db.Servers.IgnoreQueryFilters().Where(s => s.Id == enrolled.ServerId)
            .Select(s => s.OrganizationId).SingleAsync();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
        var trunk = new Asset { OrganizationId = orgId, ServerId = enrolled.ServerId, Kind = AssetKind.SipTrunk, Identifier = "fixture" };
        var otherTrunk = new Asset { OrganizationId = orgId, ServerId = enrolled.ServerId, Kind = AssetKind.SipTrunk, Identifier = "other" };
        var user = new User { OrganizationId = orgId, Email = $"voice-{Guid.NewGuid():N}@example.test", Name = "Voice admin", Role = UserRole.Admin };
        var tokens = scope.ServiceProvider.GetRequiredService<AuthTokens>();
        var session = tokens.CreateSession(user);
        db.AddRange(trunk, otherTrunk, user, session);
        await db.SaveChangesAsync();
        dashboard.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(user, session));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = timeout.Token;
        using var policy = await dashboard.PutAsJsonAsync($"/api/guards/voice/trunks/{trunk.Id}/prefixes",
            new VoicePrefixInput(["+880"], ["+999"]), ct);
        Assert.Equal(HttpStatusCode.NoContent, policy.StatusCode);
        var at = DateTimeOffset.UtcNow.AddSeconds(-5);
        using var facts = await agent.PutAsJsonAsync("/api/agent/facts", new FactsRequest(["asterisk"], ["voice"],
            new() { ["executor.voice_trunk"] = "available" }), ct);
        facts.EnsureSuccessStatusCode();
        var call = new string('a', 64);
        var allowed = new string('b', 64);
        var suspicious = Start("risky", trunk.Identifier, call, "+999");
        List<AgentEventDto> events =
        [
            Start("allowed", trunk.Identifier, allowed, "+880"),
            Start("other", otherTrunk.Identifier, allowed, "+999"),
            suspicious, suspicious,
            new("ended", at.AddSeconds(1), Modules.Voice, EventTypes.VoiceCallEnded, "info", null,
                new() { ["trunk"] = trunk.Identifier, ["callId"] = call, ["direction"] = "outbound", ["outcome"] = "no-answer" })
        ];
        using var upload = await agent.PostAsJsonAsync("/api/agent/events", new EventBatch("test", enrolled.ServerId, at, events), ct);
        upload.EnsureSuccessStatusCode();
        while (!await db.Incidents.AnyAsync(i => i.ServerId == enrolled.ServerId && i.Subtype == TollFraudRule.RuleCode, ct))
            await Task.Delay(25, ct);
        var incident = await db.Incidents.AsNoTracking().SingleAsync(i => i.ServerId == enrolled.ServerId && i.Subtype == TollFraudRule.RuleCode, ct);
        Assert.EndsWith(trunk.Id.ToString("N"), incident.Type);
        var guard = await dashboard.GetFromJsonAsync<JsonElement>("/api/guards/voice", ct);
        var activity = Assert.Single(guard.GetProperty("voiceTrunks").EnumerateArray(), item => item.GetProperty("id").GetGuid() == trunk.Id);
        Assert.Equal(2, activity.GetProperty("observedStarts").GetInt32());
        Assert.Equal(1, activity.GetProperty("observedEnds").GetInt32());
        await Apply($"/api/guards/voice/incidents/{incident.Id}/restrict", ActionKinds.RestrictVoiceTrunk);
        var restriction = await db.Actions.AsNoTracking().SingleAsync(a => a.IncidentId == incident.Id &&
            a.Kind == ActionKinds.RestrictVoiceTrunk, ct);
        await Apply($"/api/guards/voice/actions/{restriction.Id}/request-restore", ActionKinds.RestoreVoiceTrunk);
        Assert.Equal(ActionStatus.Reverted, (await db.Actions.AsNoTracking().SingleAsync(a => a.Id == restriction.Id, ct)).Status);
        var timeline = await dashboard.GetFromJsonAsync<JsonElement>($"/api/incidents/{incident.Id}", ct);
        Assert.Contains("restore_voice_trunk complete", timeline.GetProperty("actionResults").GetRawText());
        Assert.DoesNotContain(otherTrunk.Identifier, timeline.GetProperty("events").GetRawText());

        AgentEventDto Start(string id, string identifier, string callId, string prefix) =>
            new(id, at, Modules.Voice, EventTypes.VoiceCallStarted, "info", null,
                new() { ["trunk"] = identifier, ["callId"] = callId, ["direction"] = "outbound", ["destination"] = prefix });
        async Task Apply(string endpoint, string kind)
        {
            using var request = await dashboard.PostAsync(endpoint, null, ct);
            request.EnsureSuccessStatusCode();
            var actionId = (await request.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: ct)).GetProperty("id").GetGuid();
            Assert.Empty((await agent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands", ct))!);
            using var approved = await dashboard.PostAsync($"/api/actions/{actionId}/approve", null, ct);
            Assert.Equal(HttpStatusCode.NoContent, approved.StatusCode);
            var command = Assert.Single((await agent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands", ct))!);
            Assert.Equal(kind, command.Kind);
            Assert.Equal(trunk.Identifier, command.Params["trunk"]);
            using var ack = await agent.PostAsJsonAsync($"/api/agent/commands/{command.Id}/ack", new CommandAck(true, $"{kind} complete"), ct);
            Assert.Equal(HttpStatusCode.NoContent, ack.StatusCode);
        }
    }

    [Fact]
    public async Task Web_activity_reaches_incidents_dashboard_and_cpu_command_rollback()
    {
        var (agent, enrolled) = await EnrollAsync();
        using var dashboard = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var orgId = await db.Servers.IgnoreQueryFilters().Where(s => s.Id == enrolled.ServerId)
            .Select(s => s.OrganizationId).SingleAsync();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
        var org = await db.Organizations.SingleAsync(o => o.Id == orgId);
        org.Settings[RulePolicy.PlaybookKey(WebTrafficRule.RuleCode, null)] = ActionKinds.CapSiteCpu;
        var benign = new Asset { OrganizationId = orgId, ServerId = enrolled.ServerId, Kind = AssetKind.Site, Identifier = "shop.example.test" };
        var suspicious = new Asset { OrganizationId = orgId, ServerId = enrolled.ServerId, Kind = AssetKind.Site, Identifier = "account.example.test" };
        db.AddRange(benign, suspicious);
        var at = DateTimeOffset.UtcNow.AddMinutes(-2);
        var priorHour = new DateTimeOffset(at.Year, at.Month, at.Day, at.Hour, 0, 0, TimeSpan.Zero).AddDays(-1);
        foreach (var site in new[] { benign, suspicious })
        {
            db.Events.AddRange(Enumerable.Range(0, 30).Select(minute => new KellaEvent
            {
                OrganizationId = orgId, ServerId = enrolled.ServerId, AssetId = site.Id, Ts = priorHour.AddMinutes(minute),
                Module = Modules.Web, Type = EventTypes.WebRequestSummary, Attrs = Traffic(site.Identifier, "50", "5", "10", "20")
            }));
        }
        await db.SaveChangesAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = timeout.Token;
        List<AgentEventDto> observations =
        [
            Event(EventTypes.WebSourceStatus, new() { ["site"] = benign.Identifier, ["status"] = "enabled", ["cpuConfigured"] = "true" }),
            Event(EventTypes.WebRequestSummary, Traffic(benign.Identifier, "350", "20", "70", "150")),
            Event(EventTypes.WebRequestSummary, Traffic(suspicious.Identifier, "350", "310", "0", "4")),
            Event(EventTypes.WebMalwareScan, new() { ["site"] = suspicious.Identifier, ["scanner"] = "clamav", ["status"] = "scanner-error" })
        ];
        using var upload = await agent.PostAsJsonAsync("/api/agent/events", new EventBatch("test", enrolled.ServerId, at, observations), ct);
        upload.EnsureSuccessStatusCode();
        while (await db.Findings.CountAsync(f => f.ServerId == enrolled.ServerId && f.RuleCode == WebTrafficRule.RuleCode, ct) != 2 ||
            !await db.Actions.AnyAsync(a => a.ServerId == enrolled.ServerId && a.Kind == ActionKinds.CapSiteCpu, ct))
            await Task.Delay(25, ct);
        var matches = await db.Findings.AsNoTracking().Where(f => f.ServerId == enrolled.ServerId).ToListAsync(ct);
        var shop = Assert.Single(matches, f => f.Evidence.GetValueOrDefault("site") == benign.Identifier);
        var account = Assert.Single(matches, f => f.Evidence.GetValueOrDefault("site") == suspicious.Identifier);
        Assert.Equal("likely customer traffic", shop.Evidence["classification"]);
        Assert.Equal("likely attack", account.Evidence["classification"]);
        Assert.Empty((await agent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands", ct))!);
        var cpu = await db.Actions.AsNoTracking().SingleAsync(a => a.ServerId == enrolled.ServerId, ct);
        Assert.Equal(shop.IncidentId, cpu.IncidentId);
        using var approve = await dashboard.PostAsync($"/api/actions/{cpu.Id}/approve", null, ct);
        Assert.Equal(HttpStatusCode.NoContent, approve.StatusCode);
        await Acknowledge(ActionKinds.CapSiteCpu, "fixture quota set");
        using var revert = await dashboard.PostAsync($"/api/actions/{cpu.Id}/revert", null, ct);
        Assert.Equal(HttpStatusCode.NoContent, revert.StatusCode);
        await Acknowledge(ActionKinds.RestoreSiteCpu, "fixture quota restored");
        var detail = await dashboard.GetFromJsonAsync<JsonElement>($"/api/incidents/{shop.IncidentId}", ct);
        Assert.Contains("fixture quota restored", detail.GetProperty("actionResults").GetRawText());
        Assert.DoesNotContain(suspicious.Identifier, detail.GetProperty("events").GetRawText());
        var guard = await dashboard.GetFromJsonAsync<JsonElement>("/api/guards/web", ct);
        var accountSite = Assert.Single(guard.GetProperty("webSites").EnumerateArray(),
            item => item.GetProperty("id").GetGuid() == suspicious.Id);
        Assert.Equal("scanner-error", accountSite.GetProperty("scan").GetProperty("attrs").GetProperty("status").GetString());

        async Task Acknowledge(string kind, string output)
        {
            var command = Assert.Single((await agent.GetFromJsonAsync<CommandDto[]>("/api/agent/commands", ct))!);
            Assert.Equal(kind, command.Kind);
            Assert.Equal(benign.Identifier, command.Params["site"]);
            using var ack = await agent.PostAsJsonAsync($"/api/agent/commands/{command.Id}/ack", new CommandAck(true, output), ct);
            Assert.Equal(HttpStatusCode.NoContent, ack.StatusCode);
        }
        AgentEventDto Event(string type, Dictionary<string, string> attrs) =>
            new(Guid.NewGuid().ToString(), at, Modules.Web, type, "info", null, attrs);
        static Dictionary<string, string> Traffic(string site, string rpm, string login, string checkout, string networks) =>
            new() { ["site"] = site, ["rpm"] = rpm, ["loginRequests"] = login, ["checkoutRequests"] = checkout,
                ["uniqueNetworks"] = networks, ["cardinalityCapped"] = "false" };
    }

    [Fact]
    public async Task File_change_ingest_accepts_only_the_evidence_contract()
    {
        var (client, enrolled) = await EnrollAsync();
        var now = DateTimeOffset.UtcNow;
        var attrs = new Dictionary<string, string>
        {
            ["path"] = "/etc/app.conf", ["change"] = "modified", ["previousMode"] = "-rw-------", ["mode"] = "-rw-------",
        };
        var evt = new AgentEventDto("file-change-test", now, "server", "server.file_changed", "info", null, attrs);
        var batch = new EventBatch("test", enrolled.ServerId, now, [evt]);
        attrs["content"] = "local fixture";
        using var invalid = await client.PostAsJsonAsync("/api/agent/events", batch);
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        attrs.Remove("content");
        using var valid = await client.PostAsJsonAsync("/api/agent/events", batch);
        Assert.Equal(HttpStatusCode.OK, valid.StatusCode);
    }

    [Fact]
    public async Task Health_requires_fresh_heartbeats_and_records_one_recovery()
    {
        var (client, enrolled) = await EnrollAsync();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var orgId = await db.Servers.IgnoreQueryFilters().Where(s => s.Id == enrolled.ServerId)
            .Select(s => s.OrganizationId).SingleAsync();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
        var start = DateTimeOffset.UtcNow.AddSeconds(-10);
        var clock = new HealthClock(start);
        var monitor = ActivatorUtilities.CreateInstance<Kella.Infrastructure.Pipeline.ServerHealthMonitor>(
            _factory.Services, clock);

        async Task SendAsync(string type, DateTimeOffset timestamp)
        {
            var batch = new EventBatch("test", enrolled.ServerId, DateTimeOffset.UtcNow,
                [new(Guid.NewGuid().ToString("N"), timestamp, "server", type, "info", null, null)]);
            using var response = await client.PostAsJsonAsync("/api/agent/events", batch);
            response.EnsureSuccessStatusCode();
        }
        Task<ServerStatus> StatusAsync() => db.Servers.Where(s => s.Id == enrolled.ServerId)
            .Select(s => s.Status).SingleAsync();

        Assert.Equal(ServerStatus.Pending, await StatusAsync());
        await SendAsync("server.heartbeat", start.AddMinutes(-5));
        await monitor.CheckOnceAsync(default);
        Assert.Equal(ServerStatus.Offline, await StatusAsync());
        await SendAsync("server.ssh_auth_failed", start);
        await monitor.CheckOnceAsync(default);
        Assert.Equal(ServerStatus.Offline, await StatusAsync());
        await SendAsync("server.heartbeat", start);
        await monitor.CheckOnceAsync(default);
        Assert.Equal(ServerStatus.Online, await StatusAsync());
        var outage = await db.Incidents.AsNoTracking().SingleAsync(i => i.ServerId == enrolled.ServerId);
        Assert.Equal(IncidentStatus.Resolved, outage.Status);
        await monitor.CheckOnceAsync(default);
        Assert.Equal(1, await db.AuditLog.CountAsync(a => a.Verb == "incident.resolved" && a.Target == $"incident:{outage.Id}"));
        Assert.Equal(1, await db.AlertDeliveries.CountAsync(a => a.IncidentId == outage.Id &&
            a.Severity == Severity.Info && a.Channel == "dashboard"));
        clock.Now = start.AddMinutes(2);
        await monitor.CheckOnceAsync(default);
        Assert.Equal(ServerStatus.Degraded, await StatusAsync());
        clock.Now = start.AddMinutes(3);
        await monitor.CheckOnceAsync(default);
        Assert.Equal(ServerStatus.Offline, await StatusAsync());
        Assert.Equal(2, await db.Incidents.CountAsync(i => i.ServerId == enrolled.ServerId && i.Subtype == "server.down"));
    }

    private sealed class HealthClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    [Fact]
    public async Task Firewall_policy_uses_the_authenticated_server_organization()
    {
        var (client, enrolled) = await EnrollAsync();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var orgId = await db.Servers.IgnoreQueryFilters().Where(s => s.Id == enrolled.ServerId)
            .Select(s => s.OrganizationId).SingleAsync();
        var organization = await db.Organizations.SingleAsync(o => o.Id == orgId);
        organization.Settings[Kella.Infrastructure.Pipeline.OrganizationIpAllowlist.Setting] = "192.0.2.0/24";
        organization.Settings[Kella.Infrastructure.Pipeline.ActionPause.Setting] = "true";
        await db.SaveChangesAsync();

        const string path = "/api/agent/firewall-policy";
        using var response = await client.GetAsync(path);
        response.EnsureSuccessStatusCode();
        var policy = await response.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        Assert.True(policy.GetProperty("paused").GetBoolean());
        Assert.Equal("192.0.2.0/24", Assert.Single(policy.GetProperty("entries").EnumerateArray()).GetString());
        using var anonymous = _factory.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync(path)).StatusCode);
    }

    [Fact]
    public async Task Capabilities_are_validated_and_preserved_by_legacy_facts_reports()
    {
        var (client, enrolled) = await EnrollAsync();
        using var dashboard = _factory.CreateClient();
        var path = $"/api/servers/{enrolled.ServerId}";
        var report = new FactsRequest(["postfix"], ["mail"], new() { ["source.mail_log"] = "permission-denied" });
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsJsonAsync("/api/agent/facts", report)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsJsonAsync("/api/agent/facts",
            report with { Capabilities = new() { ["source.mail_log"] = "invented" } })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsJsonAsync("/api/agent/facts",
            new FactsRequest(["postfix"], ["mail"]))).StatusCode);
        var server = (await dashboard.GetFromJsonAsync<ServerListItem>(path))!;
        Assert.Equal("permission-denied", server.Capabilities!["source.mail_log"]);
    }

    [Fact]
    public async Task Delivery_limits_defer_new_enforcement_and_preserve_recovery()
    {
        using var limited = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Kella:Actions:ServerPerMinute", "1");
            builder.UseSetting("Kella:Actions:OrganizationPerMinute", "1");
        });
        using var first = limited.CreateClient();
        using var second = limited.CreateClient();
        using var scope = limited.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var signer = scope.ServiceProvider.GetRequiredService<Kella.Infrastructure.Security.CommandSigner>();
        var organization = await db.Organizations.FirstAsync();
        var firstServer = new Server { OrganizationId = organization.Id, Name = "First", KeyHash = Kella.Infrastructure.Security.Tokens.Hash("first-token") };
        var secondServer = new Server { OrganizationId = organization.Id, Name = "Second", KeyHash = Kella.Infrastructure.Security.Tokens.Hash("second-token") };
        db.Servers.AddRange(firstServer, secondServer);
        first.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "first-token");
        second.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "second-token");
        first.DefaultRequestHeaders.Add("X-Kella-Command-Version", "2");
        second.DefaultRequestHeaders.Add("X-Kella-Command-Version", "2");
        var now = DateTimeOffset.UtcNow;
        AgentCommand Queue(Server server, string kind, string ip)
        {
            var action = new KellaAction
            {
                OrganizationId = organization.Id, ServerId = server.Id, Kind = kind,
                Status = ActionStatus.Queued, Params = new() { ["ip"] = ip },
            };
            db.Actions.Add(action);
            var command = Kella.Infrastructure.Security.AgentCommands.Queue(signer, server.Id, action.Id, kind, action.Params, now.AddMinutes(10));
            db.AgentCommands.Add(command);
            return command;
        }
        Queue(firstServer, "block_ip", "192.0.2.5");
        Queue(firstServer, "block_ip", "192.0.2.6");
        var deferred = Queue(secondServer, "block_ip", "192.0.2.7");
        var recovery = Queue(secondServer, "unblock_ip", "192.0.2.8");
        await db.SaveChangesAsync();
        var delivered = Assert.Single((await first.GetFromJsonAsync<CommandDto[]>("/api/agent/commands"))!);
        Assert.Empty((await first.GetFromJsonAsync<CommandDto[]>("/api/agent/commands"))!);
        Assert.Equal(recovery.Id, Assert.Single((await second.GetFromJsonAsync<CommandDto[]>("/api/agent/commands"))!).Id);
        db.ChangeTracker.Clear();
        var used = await db.AgentCommands.SingleAsync(c => c.Id == delivered.Id);
        used.EnforcementDeliveredAt = now.AddMinutes(-2);
        await db.SaveChangesAsync();
        Assert.Equal(deferred.Id, Assert.Single((await second.GetFromJsonAsync<CommandDto[]>("/api/agent/commands"))!).Id);
    }

    [Fact]
    public async Task Empty_playbook_keeps_detection_and_suppresses_actions()
    {
        var (client, enrolled) = await EnrollAsync();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var server = await db.Servers.IgnoreQueryFilters().SingleAsync(s => s.Id == enrolled.ServerId);
        var organization = await db.Organizations.SingleAsync(o => o.Id == server.OrganizationId);
        organization.Settings[Kella.Infrastructure.Pipeline.RulePolicy.PlaybookKey("ssh.bruteforce", null)] = "";
        await db.SaveChangesAsync();

        var now = DateTimeOffset.UtcNow;
        var events = Enumerable.Range(0, 10).Select(i => new AgentEventDto(
            $"playbook-{i}", now.AddSeconds(i), "server", "server.ssh_auth_failed", "info", "192.0.2.41", [])).ToList();
        (await client.PostAsJsonAsync("/api/agent/events", new EventBatch("test", enrolled.ServerId, now, events))).EnsureSuccessStatusCode();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        while (!await db.Findings.IgnoreQueryFilters().AnyAsync(f => f.ServerId == enrolled.ServerId, timeout.Token))
            await Task.Delay(50, timeout.Token);
        Assert.False(await db.Actions.IgnoreQueryFilters().AnyAsync(a => a.ServerId == enrolled.ServerId, timeout.Token));
        Assert.Empty((await client.GetFromJsonAsync<CommandDto[]>("/api/agent/commands", timeout.Token))!);
    }

    [Fact]
    public async Task Approval_policy_waits_for_dashboard_decision_before_delivering_a_command()
    {
        var (client, enrolled) = await EnrollAsync();
        using var dashboard = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var server = await db.Servers.IgnoreQueryFilters().SingleAsync(s => s.Id == enrolled.ServerId);
        var organization = await db.Organizations.SingleAsync(o => o.Id == server.OrganizationId);
        organization.Settings["rules:organization:ssh.bruteforce"] = "approval-required";
        await db.SaveChangesAsync();

        var now = DateTimeOffset.UtcNow;
        var events = Enumerable.Range(0, 10).Select(i => new AgentEventDto(
            $"approval-{i}", now.AddSeconds(i), "server", "server.ssh_auth_failed", "info", "192.0.2.40", [])).ToList();
        (await client.PostAsJsonAsync("/api/agent/events", new EventBatch("test", enrolled.ServerId, now, events))).EnsureSuccessStatusCode();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var actions = db.Actions.IgnoreQueryFilters().AsNoTracking().Where(a => a.ServerId == enrolled.ServerId);
        while (!await actions.AnyAsync(timeout.Token))
            await Task.Delay(50, timeout.Token);
        var action = await actions.SingleAsync(timeout.Token);
        Assert.Equal(ActionStatus.PendingApproval, action.Status);
        Assert.Empty((await client.GetFromJsonAsync<CommandDto[]>("/api/agent/commands", timeout.Token))!);

        (await dashboard.PostAsync($"/api/actions/{action.Id}/approve", null, timeout.Token)).EnsureSuccessStatusCode();
        var command = Assert.Single((await client.GetFromJsonAsync<CommandDto[]>("/api/agent/commands", timeout.Token))!);
        Assert.Equal(action.Id, command.ActionId);
    }

    [Fact]
    public async Task Retried_batches_are_stored_once_with_server_scoped_tenant_attribution()
    {
        var (client, enrolled) = await EnrollAsync();
        Guid organizationId;
        var tenantId = Guid.NewGuid();
        var workspaceId = Guid.NewGuid();
        var assetId = Guid.NewGuid();
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            organizationId = (await db.Servers.IgnoreQueryFilters().SingleAsync(s => s.Id == enrolled.ServerId)).OrganizationId;
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
            db.Tenants.Add(new Tenant { Id = tenantId, OrganizationId = organizationId, Name = "Mapped customer" });
            db.Workspaces.Add(new Workspace { Id = workspaceId, OrganizationId = organizationId, Name = "Mail" });
            db.Assets.Add(new Asset { Id = assetId, OrganizationId = organizationId, ServerId = enrolled.ServerId, TenantId = tenantId, WorkspaceId = workspaceId, Kind = AssetKind.Mailbox, Identifier = "bill@example.com" });
            await db.SaveChangesAsync();
        }
        var now = DateTimeOffset.UtcNow;
        var first = new EventBatch("0.1.0", enrolled.ServerId, now,
            [new AgentEventDto("stable-id", now, "mail", "mail.auth_succeeded", "info", null, new() { ["user"] = "BILL@EXAMPLE.COM" })]);
        var invalid = first with { Events = [first.Events[0], first.Events[0] with { Id = "invalid", Type = "mail.invalid" }] };
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/agent/events", invalid)).StatusCode);
        using (var check = _factory.Services.CreateScope())
        {
            check.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
            Assert.False(await check.ServiceProvider.GetRequiredService<KellaDbContext>().Events.AnyAsync());
        }
        (await client.PostAsJsonAsync("/api/agent/events", first)).EnsureSuccessStatusCode();
        (await client.PostAsJsonAsync("/api/agent/events", first with
        {
            Events = [first.Events[0] with { Ts = now.AddSeconds(1) }],
        })).EnsureSuccessStatusCode();
        (await client.PostAsJsonAsync("/api/agent/events", new EventBatch("0.1.0", enrolled.ServerId, now,
            [new AgentEventDto("end-of-batch", now.AddSeconds(1), "server", "server.heartbeat", "info", null, [])]))).EnsureSuccessStatusCode();
        using var read = _factory.Services.CreateScope();
        read.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
        var store = read.ServiceProvider.GetRequiredService<KellaDbContext>();
        List<KellaEvent> events = [];
        for (var attempt = 0; attempt < 100; attempt++)
        {
            events = await store.Events.AsNoTracking().Where(e => e.ServerId == enrolled.ServerId).ToListAsync();
            if (events.Count >= 2) break;
            await Task.Delay(50);
        }
        Assert.Equal(2, events.Count);
        var attributed = Assert.Single(events, e => e.Module == "mail");
        Assert.Equal(tenantId, attributed.TenantId);
        Assert.Equal(assetId, attributed.AssetId);
        Assert.Equal(workspaceId, attributed.WorkspaceId);
        Assert.Null(Assert.Single(events, e => e.Module == "server").TenantId);
    }

    [Fact]
    public async Task Gzip_upload_rejects_a_body_that_exceeds_the_decompressed_limit()
    {
        var (client, enrolled) = await EnrollAsync();
        using var buffer = new MemoryStream();
        await using (var gzip = new System.IO.Compression.GZipStream(buffer, System.IO.Compression.CompressionMode.Compress, leaveOpen: true))
        {
            var now = DateTimeOffset.UtcNow;
            var batch = new EventBatch("test", enrolled.ServerId, now,
                [new AgentEventDto("oversize", now, "server", "server.heartbeat", "info", null,
                    new() { ["value"] = new string('a', 4 * 1024 * 1024) })]);
            await System.Text.Json.JsonSerializer.SerializeAsync(gzip, batch, System.Text.Json.JsonSerializerOptions.Web);
        }
        Assert.True(buffer.Length < 16 * 1024);
        using var content = new ByteArrayContent(buffer.ToArray());
        content.Headers.ContentType = new("application/json");
        content.Headers.ContentEncoding.Add("gzip");
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await client.PostAsync("/api/agent/events", content)).StatusCode);
    }

    [Fact]
    public async Task Enroll_rejects_unknown_key()
    {
        var client = _factory.CreateClient();
        var res = await client.PostAsJsonAsync("/api/agent/enroll",
            new EnrollRequest("kella_wrong", "h", "linux", 1, 512, null, "0.1.0"));
        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    [Fact]
    public async Task Agent_endpoints_require_token()
    {
        var client = _factory.CreateClient();
        var res = await client.GetAsync("/api/agent/commands");
        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    [Theory]
    [InlineData("203.0.113.10", null)]
    [InlineData("198.51.100.10", "198.51.100.0/24")]
    [InlineData("::ffff:198.51.100.10", "198.51.100.0/24")]
    [InlineData("2001:db8::42", "2001:db8::/32")]
    public async Task Agent_poll_expires_a_queued_block_for_a_protected_ip(string ip, string? allowlist)
    {
        var (client, enrolled) = await EnrollAsync();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        if (allowlist is not null)
        {
            var server = await db.Servers.IgnoreQueryFilters().SingleAsync(s => s.Id == enrolled.ServerId);
            var organization = await db.Organizations.SingleAsync(o => o.Id == server.OrganizationId);
            organization.Settings["actions.ip_allowlist"] = allowlist;
        }
        var command = new AgentCommand
        {
            ServerId = enrolled.ServerId, ActionId = Guid.NewGuid(),
            Payload = System.Text.Json.JsonSerializer.Serialize(new
            {
                kind = "block_ip", @params = new { ip }, expiresAt = DateTimeOffset.UtcNow.AddMinutes(5),
            }),
        };
        db.AgentCommands.Add(command);
        await db.SaveChangesAsync();
        Assert.Empty((await client.GetFromJsonAsync<CommandDto[]>("/api/agent/commands"))!);
        Assert.Equal("expired", await db.AgentCommands.Where(c => c.Id == command.Id).Select(c => c.Status).SingleAsync());
    }

    [Fact]
    public async Task Queued_legacy_command_requires_upgrade_and_is_signed_as_v2()
    {
        var (client, enrolled) = await EnrollAsync();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var command = new AgentCommand
        {
            ServerId = enrolled.ServerId, ActionId = Guid.NewGuid(), Signature = "legacy",
            Payload = """{"kind":"block_ip","params":{"ip":"192.0.2.12"},"expiresAt":""" +
                System.Text.Json.JsonSerializer.Serialize(DateTimeOffset.UtcNow.AddMinutes(5)) + "}",
        };
        db.AgentCommands.Add(command);
        await db.SaveChangesAsync();
        client.DefaultRequestHeaders.Remove("X-Kella-Command-Version");
        Assert.Equal((HttpStatusCode)426, (await client.GetAsync("/api/agent/commands")).StatusCode);
        client.DefaultRequestHeaders.Add("X-Kella-Command-Version", "2");
        var delivered = Assert.Single((await client.GetFromJsonAsync<CommandDto[]>("/api/agent/commands"))!);
        Assert.Equal(2, delivered.Version);
        Assert.Equal(enrolled.ServerId, delivered.ServerId);
        Assert.Equal(command.Id, delivered.Id);
        Assert.Equal(command.ActionId, delivered.ActionId);
        var payload = Kella.Infrastructure.Security.CommandSigner.CanonicalPayload(delivered.Id, delivered.ServerId,
            delivered.ActionId, delivered.Kind, delivered.Params, delivered.ExpiresAt);
        Assert.True(Kella.Infrastructure.Security.CommandSigner.Verify(enrolled.CommandPublicKey, payload, delivered.Signature));
    }

    [Fact]
    public async Task Legacy_automatic_hold_returns_to_approval_before_delivery()
    {
        var (client, enrolled) = await EnrollAsync();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var server = await db.Servers.IgnoreQueryFilters().SingleAsync(s => s.Id == enrolled.ServerId);
        var action = new KellaAction
        {
            OrganizationId = server.OrganizationId, ServerId = server.Id, Kind = "hold_sender",
            Mode = ActionMode.Auto, Status = ActionStatus.Queued, Params = new() { ["sender"] = "test@example.com" },
        };
        var signer = scope.ServiceProvider.GetRequiredService<Kella.Infrastructure.Security.CommandSigner>();
        var command = Kella.Infrastructure.Security.AgentCommands.Queue(signer, server.Id, action.Id,
            action.Kind, action.Params, DateTimeOffset.UtcNow.AddMinutes(5));
        db.AddRange(action, command);
        await db.SaveChangesAsync();
        Assert.Empty((await client.GetFromJsonAsync<CommandDto[]>("/api/agent/commands"))!);
        Assert.Equal(ActionStatus.PendingApproval, await db.Actions.IgnoreQueryFilters().Where(a => a.Id == action.Id)
            .Select(a => a.Status).SingleAsync());
        using var dashboard = _factory.CreateClient();
        (await dashboard.PostAsync($"/api/actions/{action.Id}/approve", null)).EnsureSuccessStatusCode();
        var approved = Assert.Single((await client.GetFromJsonAsync<CommandDto[]>("/api/agent/commands"))!);
        Assert.NotEqual(command.Id, approved.Id);
        Assert.Equal(action.Id, approved.ActionId);
    }

    [Fact]
    public async Task Ssh_bruteforce_events_produce_a_block_ip_command()
    {
        var (client, enrolled) = await EnrollAsync();
        var now = DateTimeOffset.UtcNow;
        var events = Enumerable.Range(0, 12).Select(i => new AgentEventDto(
            Guid.NewGuid().ToString(), now.AddSeconds(i), "server", "server.ssh_auth_failed", "info",
            "198.51.100.7", new() { ["user"] = "root" })).ToList();

        var post = await client.PostAsJsonAsync("/api/agent/events",
            new EventBatch("0.1.0", enrolled.ServerId, now, events));
        post.EnsureSuccessStatusCode();

        // Rule engine runs asynchronously; long-poll for the resulting command.
        CommandDto[] cmds = [];
        for (var attempt = 0; attempt < 10 && cmds.Length == 0; attempt++)
            cmds = (await client.GetFromJsonAsync<CommandDto[]>("/api/agent/commands?wait=1"))!;

        var cmd = Assert.Single(cmds);
        Assert.Equal("block_ip", cmd.Kind);
        Assert.Equal("198.51.100.7", cmd.Params["ip"]);

        var ack = await client.PostAsJsonAsync($"/api/agent/commands/{cmd.Id}/ack", new CommandAck(true, "added to kella_block"));
        Assert.Equal(HttpStatusCode.NoContent, ack.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsJsonAsync($"/api/agent/commands/{cmd.Id}/ack",
            new CommandAck(false, "second acknowledgement"))).StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        Assert.Equal("succeeded", (await db.AgentCommands.SingleAsync(c => c.Id == cmd.Id)).Status);
        Assert.Equal(1, await db.AuditLog.IgnoreQueryFilters().CountAsync(a => a.Target == $"action:{cmd.ActionId}"));

        using var dashboard = _factory.CreateClient();
        var revertPath = $"/api/actions/{cmd.ActionId}/revert";
        Assert.Equal(HttpStatusCode.NoContent, (await dashboard.PostAsync(revertPath, null)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await dashboard.PostAsync(revertPath, null)).StatusCode);
        Assert.Equal(ActionStatus.Succeeded, await db.Actions.IgnoreQueryFilters()
            .Where(a => a.Id == cmd.ActionId).Select(a => a.Status).SingleAsync());
        var unblock = Assert.Single((await client.GetFromJsonAsync<CommandDto[]>("/api/agent/commands"))!);
        Assert.Equal("unblock_ip", unblock.Kind);
        Assert.Equal(cmd.Params["ip"], unblock.Params["ip"]);
        var original = await db.Actions.IgnoreQueryFilters().AsNoTracking().SingleAsync(a => a.Id == cmd.ActionId);
        var overlapping = new KellaAction
        {
            OrganizationId = original.OrganizationId, ServerId = original.ServerId,
            Kind = "block_ip", Mode = ActionMode.Approval, Status = ActionStatus.PendingApproval,
            Params = new() { ["ip"] = cmd.Params["ip"] },
        };
        db.Actions.Add(overlapping);
        await db.SaveChangesAsync();
        var approvePath = $"/api/actions/{overlapping.Id}/approve";
        Assert.Equal(HttpStatusCode.Conflict, (await dashboard.PostAsync(approvePath, null)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsJsonAsync($"/api/agent/commands/{unblock.Id}/ack",
            new CommandAck(false, "temporary failure"))).StatusCode);
        Assert.Equal(ActionStatus.Succeeded, await db.Actions.IgnoreQueryFilters()
            .Where(a => a.Id == cmd.ActionId).Select(a => a.Status).SingleAsync());
        Assert.Equal(HttpStatusCode.NoContent, (await dashboard.PostAsync(revertPath, null)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await dashboard.PostAsync(revertPath, null)).StatusCode);
        var retried = Assert.Single((await client.GetFromJsonAsync<CommandDto[]>("/api/agent/commands"))!);
        Assert.NotEqual(unblock.Id, retried.Id);
        Assert.Equal(unblock.ActionId, retried.ActionId);
        Assert.Equal(unblock.Params["ip"], retried.Params["ip"]);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsJsonAsync($"/api/agent/commands/{unblock.Id}/ack",
            new CommandAck(true, "duplicate acknowledgement"))).StatusCode);
        Assert.Equal(ActionStatus.Succeeded, await db.Actions.IgnoreQueryFilters()
            .Where(a => a.Id == cmd.ActionId).Select(a => a.Status).SingleAsync());
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsJsonAsync($"/api/agent/commands/{retried.Id}/ack",
            new CommandAck(true, "unblocked"))).StatusCode);
        Assert.Equal(ActionStatus.Reverted, await db.Actions.IgnoreQueryFilters()
            .Where(a => a.Id == cmd.ActionId).Select(a => a.Status).SingleAsync());
        Assert.Equal(HttpStatusCode.NoContent, (await dashboard.PostAsync(revertPath, null)).StatusCode);
        Assert.Equal(1, await db.AuditLog.IgnoreQueryFilters()
            .CountAsync(a => a.Target == $"action:{cmd.ActionId}" && a.Verb == "action.revert_requested"));
        Assert.Equal(1, await db.AuditLog.IgnoreQueryFilters()
            .CountAsync(a => a.Target == $"action:{cmd.ActionId}" && a.Verb == "action.revert_retried"));
        Assert.Equal(HttpStatusCode.NoContent, (await dashboard.PostAsync(approvePath, null)).StatusCode);
    }
}
