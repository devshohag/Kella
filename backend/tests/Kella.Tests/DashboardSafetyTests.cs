using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Kella.Api.Auth;
using Kella.Api.Endpoints;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Rules;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

public sealed class DashboardSafetyTests : IDisposable
{
    private readonly WebApplicationFactory<Program> _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
    {
        b.UseEnvironment("Development");
        b.UseSetting("ConnectionStrings:Postgres", "");
        b.UseSetting("Nats:Url", "");
        b.UseSetting("Kella:RunPipelineInApi", "false");
        b.UseSetting("Kella:DevOrg:Enabled", "false");
        b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
        b.UseSetting("Kella:Jwt:SecureCookies", "false");
        b.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
        b.UseSetting("Kella:Commands:PrivateKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    });

    private static async Task SignInAsync(HttpClient client, IServiceProvider services, User user)
    {
        var db = services.GetRequiredService<KellaDbContext>();
        if (db.Entry(user).State == EntityState.Detached)
            db.Users.Add(user);
        var tokens = services.GetRequiredService<AuthTokens>();
        var session = tokens.CreateSession(user);
        db.AuthSessions.Add(session);
        await db.SaveChangesAsync();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(user, session));
    }

    [Fact]
    public async Task Service_recovery_is_scoped_to_the_unit_and_ignores_stale_transitions()
    {
        using var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "Service recovery" };
        db.Organizations.Add(org);
        await db.SaveChangesAsync();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org.Id);
        var engine = ActivatorUtilities.CreateInstance<RuleEngineService>(_factory.Services);
        var rule = new ServiceAvailabilityRule();
        var now = DateTimeOffset.UtcNow;
        var server = Guid.NewGuid();
        async Task TransitionAsync(string type, string service, DateTimeOffset ts)
        {
            var evt = new KellaEvent
            {
                OrganizationId = org.Id, ServerId = server, Ts = ts, Type = type, Module = "server",
                Attrs = new() { ["service"] = service },
            };
            await engine.PersistMatchAsync(evt, Assert.IsType<Kella.Core.RuleMatch>(rule.Evaluate(evt)));
        }
        await TransitionAsync(EventTypes.ServiceDown, "nginx.service", now);
        await TransitionAsync(EventTypes.ServiceDown, "nginx.service", now);
        await TransitionAsync(EventTypes.ServiceDown, "postfix.service", now);
        await TransitionAsync(EventTypes.ServiceUp, "nginx.service", now.AddSeconds(-1));
        Assert.Equal(2, await db.Incidents.CountAsync(i => i.Status == IncidentStatus.Open));
        await TransitionAsync(EventTypes.ServiceUp, "nginx.service", now.AddSeconds(10));
        await TransitionAsync(EventTypes.ServiceDown, "nginx.service", now.AddSeconds(5));
        var incidents = await db.Incidents.AsNoTracking().ToDictionaryAsync(incident => incident.Type);
        Assert.Equal(2, incidents.Count);
        Assert.Equal(IncidentStatus.Resolved, incidents["server.service_down:nginx.service"].Status);
        Assert.Equal(IncidentStatus.Open, incidents["server.service_down:postfix.service"].Status);
        Assert.Equal(1, await db.AuditLog.CountAsync(entry => entry.Verb == "incident.resolved"));
    }

    [Fact]
    public async Task Host_metrics_export_retries_the_receipt_and_uses_trusted_series_labels()
    {
        using var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "Metrics export" };
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org.Id);
        var evt = new KellaEvent
        {
            OrganizationId = org.Id, ServerId = Guid.NewGuid(), Ts = DateTimeOffset.UtcNow,
            Module = "server", Type = EventTypes.ServerHeartbeat,
            Attrs = new() { ["cpuPct"] = "40", ["memPct"] = "NaN", ["organization_id"] = "ignored" },
        };
        var receipt = new EventReceipt { Id = evt.Id, OrganizationId = org.Id, EventTs = evt.Ts, ReceivedAt = evt.Ts };
        db.AddRange(org, evt, receipt);
        await db.SaveChangesAsync();
        var attempts = 0;
        using var target = new VictoriaHostMetrics(new HttpClient(new TestHttpMessageHandler(request =>
        {
            attempts++;
            Assert.Equal("/api/v1/import", request.RequestUri?.AbsolutePath);
            var body = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            using var sample = System.Text.Json.JsonDocument.Parse(body);
            var labels = sample.RootElement.GetProperty("metric");
            Assert.Equal(org.Id.ToString("N"), labels.GetProperty("organization_id").GetString());
            Assert.Equal(evt.ServerId.ToString("N"), labels.GetProperty("server_id").GetString());
            Assert.Equal("kella_host_cpu_pct", labels.GetProperty("__name__").GetString());
            if (attempts == 1) throw new HttpRequestException("Metrics store unavailable");
        })) { BaseAddress = new Uri("http://metrics.test/") });
        var exporter = ActivatorUtilities.CreateInstance<HostMetricsExportService>(_factory.Services, target);
        await Assert.ThrowsAsync<HttpRequestException>(() => exporter.ExportPendingAsync(CancellationToken.None));
        await db.Entry(receipt).ReloadAsync();
        Assert.Null(receipt.MetricsExportedAt);
        await exporter.ExportPendingAsync(CancellationToken.None);
        await exporter.ExportPendingAsync(CancellationToken.None);
        await db.Entry(receipt).ReloadAsync();
        Assert.NotNull(receipt.MetricsExportedAt);
        Assert.Equal(2, attempts);
    }

    [Fact]
    public async Task Host_usage_recovery_closes_only_the_matching_resource_incident()
    {
        using var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var organization = new Organization { Name = "Host usage recovery" };
        db.Organizations.Add(organization);
        await db.SaveChangesAsync();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organization.Id);
        var evt = new KellaEvent
        {
            OrganizationId = organization.Id, ServerId = Guid.NewGuid(), Ts = DateTimeOffset.UtcNow,
            Module = "server", Type = EventTypes.ServerHeartbeat,
        };
        var engine = ActivatorUtilities.CreateInstance<RuleEngineService>(_factory.Services);
        var cpu = new Kella.Core.RuleMatch("server.cpu_high", Severity.Warning, "CPU high", "", new Dictionary<string, string>(), []);
        var disk = cpu with { RuleCode = "server.disk_high", Title = "Disk high" };
        await engine.PersistMatchAsync(evt, cpu);
        await engine.PersistMatchAsync(evt, disk);
        evt.Ts = evt.Ts.AddMinutes(5);
        await engine.PersistMatchAsync(evt, cpu with { IsRecovery = true, Summary = "CPU recovered" });
        await engine.PersistMatchAsync(evt, cpu with { IsRecovery = true });
        var incidents = await db.Incidents.AsNoTracking().ToDictionaryAsync(incident => incident.Type);
        Assert.Equal(IncidentStatus.Resolved, incidents[cpu.RuleCode].Status);
        Assert.Equal(IncidentStatus.Open, incidents[disk.RuleCode].Status);
        Assert.Equal(1, await db.AuditLog.CountAsync(entry => entry.Verb == "incident.resolved"));
    }

    [Fact]
    public async Task Mail_setup_distinguishes_observed_identity_from_unattributed_traffic()
    {
        using var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "Mail setup evidence" };
        var observed = new Server { OrganizationId = org.Id, Name = "Observed", Guards = ["mail"], PublicIp = "192.0.2.12" };
        var unverified = new Server { OrganizationId = org.Id, Name = "Unverified", Guards = ["mail"] };
        KellaEvent MailEvent(Server server, string type, Dictionary<string, string> attrs) => new()
        {
            OrganizationId = org.Id, ServerId = server.Id, Module = "mail", Type = type,
            Ts = DateTimeOffset.UtcNow.AddMinutes(-1), Attrs = attrs,
        };
        db.AddRange(org, observed, unverified,
            MailEvent(observed, EventTypes.MailAuthSucceeded, new() { ["user"] = "mailbox@example.test" }),
            MailEvent(unverified, EventTypes.MailMessageQueued, new() { ["sender"] = "mailbox@example.test", ["authenticated"] = "false" }));
        await db.SaveChangesAsync();
        await SignInAsync(client, scope.ServiceProvider, new User
        {
            OrganizationId = org.Id, Name = "Mail viewer", Email = $"{Guid.NewGuid():N}@test.local", Role = UserRole.Viewer,
        });
        var response = await client.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/guards/mail");
        var setup = response.GetProperty("servers").EnumerateArray()
            .ToDictionary(s => s.GetProperty("id").GetGuid(), s => s.GetProperty("mailSetup"));
        Assert.Equal("192.0.2.12", setup[observed.Id].GetProperty("reportedPublicIp").GetString());
        Assert.Equal(System.Text.Json.JsonValueKind.String, setup[observed.Id].GetProperty("authIdentityObservedAt").ValueKind);
        Assert.Equal(System.Text.Json.JsonValueKind.Null, setup[unverified.Id].GetProperty("authIdentityObservedAt").ValueKind);
        var path = $"/api/servers/{observed.Id}/mail-sending-ip";
        var sending = new MailSendingIpInput("2001:db8::15");
        using var denied = await client.PutAsJsonAsync(path, sending);
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        await SignInAsync(client, scope.ServiceProvider, new User
        {
            OrganizationId = org.Id, Name = "Mail admin", Email = $"{Guid.NewGuid():N}@test.local", Role = UserRole.Admin,
        });
        using var invalid = await client.PutAsJsonAsync(path, new MailSendingIpInput("ff02::1"));
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        using var saved = await client.PutAsJsonAsync(path, sending);
        Assert.Equal(HttpStatusCode.NoContent, saved.StatusCode);
        var updated = await client.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/guards/mail");
        var updatedSetup = updated.GetProperty("servers").EnumerateArray()
            .Single(s => s.GetProperty("id").GetGuid() == observed.Id).GetProperty("mailSetup");
        Assert.Equal("2001:db8::15", updatedSetup.GetProperty("smtpSendingIp").GetString());
    }

    [Fact]
    public async Task Mail_purge_requires_an_admin_and_explicit_confirmation_before_creating_a_command()
    {
        using var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "Mail purge access" };
        var server = new Server { OrganizationId = org.Id, Name = "mail" };
        var hold = new KellaAction
        {
            OrganizationId = org.Id, ServerId = server.Id, Kind = ActionKinds.HoldSender,
            Status = ActionStatus.Succeeded, Params = new() { ["sender"] = "mailbox@example.test" },
        };
        db.AddRange(org, server, hold);
        await db.SaveChangesAsync();
        var request = new MailActionRequest(ActionKinds.DeleteHeldMessages, "4fznK2064DxCSLY");
        var path = $"/api/actions/{hold.Id}/mail-remediation";

        await SignInAsync(client, scope.ServiceProvider, Account(UserRole.Responder));
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync(path, request)).StatusCode);
        await SignInAsync(client, scope.ServiceProvider, Account(UserRole.Admin));
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync(path, request with { QueueId = "ALL" })).StatusCode);
        var created = await client.PostAsJsonAsync(path, request);
        created.EnsureSuccessStatusCode();
        var id = (await created.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>()).GetProperty("id").GetGuid();
        var approve = $"/api/actions/{id}/approve";
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync(approve, null)).StatusCode);
        Assert.False(await db.AgentCommands.IgnoreQueryFilters().AnyAsync(command => command.ActionId == id));

        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsJsonAsync(approve, new ActionConfirmation(true))).StatusCode);
        Assert.True(await db.AgentCommands.IgnoreQueryFilters().AnyAsync(command => command.ActionId == id));

        User Account(UserRole role) => new()
        {
            OrganizationId = org.Id, Name = role.ToString(), Role = role, Email = $"{Guid.NewGuid():N}@example.test"
        };
    }

    [Fact]
    public async Task Web_quarantine_requires_finding_scope_and_explicit_admin_approval()
    {
        using var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "Web quarantine access" };
        var server = new Server { OrganizationId = org.Id, Name = "web" };
        var site = new Asset { OrganizationId = org.Id, ServerId = server.Id, Kind = AssetKind.Site, Identifier = "shop.example.test" };
        var incident = new Incident { OrganizationId = org.Id, ServerId = server.Id, Number = 500,
            Type = $"web.malware:{site.Id:N}:file", Title = "Detection" };
        var finding = new Finding { OrganizationId = org.Id, ServerId = server.Id, IncidentId = incident.Id,
            RuleCode = WebMalwareRule.RuleCode, Title = "Detection",
            Evidence = new() { ["site"] = site.Identifier, ["path"] = "uploads/file.php", ["sha256"] = new string('0', 64) } };
        db.AddRange(org, server, site, incident, finding);
        await db.SaveChangesAsync();
        var path = $"/api/guards/web/findings/{finding.Id}/quarantine";
        await SignInAsync(client, scope.ServiceProvider, Account(UserRole.Responder));
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync(path, null)).StatusCode);
        await SignInAsync(client, scope.ServiceProvider, Account(UserRole.Admin));
        var created = await client.PostAsync(path, null);
        created.EnsureSuccessStatusCode();
        var id = (await created.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>()).GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.Conflict, (await client.PostAsync(path, null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync($"/api/actions/{id}/approve", null)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent,
            (await client.PostAsJsonAsync($"/api/actions/{id}/approve", new ActionConfirmation(true))).StatusCode);
        Assert.True(await db.AgentCommands.IgnoreQueryFilters().AnyAsync(command => command.ActionId == id));

        User Account(UserRole role) => new()
        {
            OrganizationId = org.Id, Role = role, Name = role.ToString(), Email = $"{Guid.NewGuid():N}@example.test"
        };
    }

    [Fact]
    public async Task Server_incident_and_audit_links_keep_the_requested_scope()
    {
        using var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "Server navigation" };
        var serverId = Guid.NewGuid();
        var incident = new Incident { OrganizationId = org.Id, ServerId = serverId, Number = 2100, Type = "server", Title = "Selected" };
        var unrelated = new Incident { OrganizationId = org.Id, ServerId = Guid.NewGuid(), Number = 2101, Type = "server", Title = "Unrelated" };
        var action = new KellaAction { OrganizationId = org.Id, ServerId = serverId, IncidentId = incident.Id, Kind = "block_ip" };
        AuditEntry Entry(string target) => new() { OrganizationId = org.Id, ActorType = "system", ActorId = "test", Verb = "fixture", Target = target };
        db.AddRange(org, incident, unrelated, action,
            Entry($"incident:{incident.Id}"), Entry($"action:{action.Id}"), Entry($"incident:{unrelated.Id}"));
        await db.SaveChangesAsync();
        await SignInAsync(client, scope.ServiceProvider, new User
        {
            OrganizationId = org.Id, Name = "Admin", Email = $"{Guid.NewGuid():N}@test.local", Role = UserRole.Admin,
        });
        var incidents = await client.GetFromJsonAsync<IncidentListItem[]>($"/api/incidents?serverId={serverId}");
        Assert.Equal(incident.Id, Assert.Single(incidents!).Id);
        var audit = await client.GetFromJsonAsync<System.Text.Json.JsonElement>($"/api/audit?incidentId={incident.Id}");
        var targets = audit.GetProperty("entries").EnumerateArray().Select(entry => entry.GetProperty("target").GetString()).ToArray();
        Assert.Equal(2, targets.Length);
        Assert.Contains($"action:{action.Id}", targets);
        Assert.Contains($"incident:{incident.Id}", targets);
    }

    [Fact]
    public async Task Threat_enrichment_updates_incident_evidence_without_creating_actions()
    {
        using var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "Threat evidence" };
        var incident = new Incident { OrganizationId = org.Id, Number = 2100, Type = "server", Title = "Fixture" };
        var finding = new Finding
        {
            OrganizationId = org.Id, ServerId = Guid.NewGuid(), IncidentId = incident.Id, RuleCode = "fixture",
            Title = "Fixture", Summary = "Fixture", FirstSeen = DateTimeOffset.UtcNow, LastSeen = DateTimeOffset.UtcNow,
            Evidence = new() { ["sourceIp"] = "192.0.2.10", ["domain"] = "EXAMPLE.COM", ["sha256"] = new string('a', 64) },
        };
        db.AddRange(org, incident, finding);
        await db.SaveChangesAsync();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org.Id);
        var clock = TimeProvider.System;
        using var feed = new HttpThreatFeed(new HttpClient(new TestHttpMessageHandler(request =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal("https://fixture.example/reputation", request.RequestUri!.AbsoluteUri);
        })), new Uri("https://fixture.example/reputation"), clock);
        var service = ActivatorUtilities.CreateInstance<ThreatEnrichmentService>(_factory.Services,
            new Kella.Core.IThreatFeed[] { feed }, new ThreatReputationCache(clock), clock);
        await service.EnrichAsync(default);
        await db.Entry(finding).ReloadAsync();
        Assert.NotNull(finding.ReputationCheckDueAt);
        using var evidence = System.Text.Json.JsonDocument.Parse(finding.Evidence[ThreatEnrichmentService.EvidenceKey]);
        Assert.Equal(3, evidence.RootElement.GetArrayLength());
        Assert.All(evidence.RootElement.EnumerateArray(), item =>
            Assert.Equal((int)Kella.Core.ReputationVerdict.Unavailable, item.GetProperty("reputation").GetProperty("verdict").GetInt32()));
        Assert.Empty(await db.Actions.ToListAsync());
    }

    [Fact]
    public async Task File_change_history_exposes_only_scoped_evidence()
    {
        using var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var organization = new Organization { Name = "File integrity owner" };
        var other = new Organization { Name = "Other file integrity owner" };
        var server = new Server { OrganizationId = organization.Id, Name = "Owned" };
        var foreign = new Server { OrganizationId = other.Id, Name = "Foreign" };
        KellaEvent Changed(Server source, string path, string change) => new()
        {
            OrganizationId = source.OrganizationId, ServerId = source.Id, Ts = DateTimeOffset.UtcNow.AddMinutes(-1),
            Module = "server", Type = EventTypes.FileChanged,
            Attrs = new() { ["path"] = path, ["change"] = change, ["mode"] = "-rw-r--r--", ["content"] = "fixture-secret" },
        };
        db.AddRange(organization, other, server, foreign, Changed(server, "/etc/app.conf", "modified"),
            Changed(server, "/etc/invalid", "unknown"), Changed(foreign, "/etc/foreign", "deleted"));
        await db.SaveChangesAsync();
        await SignInAsync(client, scope.ServiceProvider, new User
        {
            OrganizationId = organization.Id, Name = "Viewer", Email = $"{Guid.NewGuid():N}@test.local", Role = UserRole.Viewer,
        });
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/api/servers/{foreign.Id}/file-changes")).StatusCode);
        using var response = await client.GetAsync($"/api/servers/{server.Id}/file-changes");
        response.EnsureSuccessStatusCode();
        Assert.DoesNotContain("fixture-secret", await response.Content.ReadAsStringAsync());
        var item = Assert.Single((await response.Content.ReadFromJsonAsync<FileChangeItem[]>())!);
        Assert.Equal("/etc/app.conf", item.Path);
        Assert.Equal("modified", item.Change);
    }

    [Fact]
    public async Task Metrics_history_is_scoped_to_the_viewers_server_and_normalizes_values()
    {
        using var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var organization = new Organization { Name = "Metrics owner" };
        var other = new Organization { Name = "Other metrics owner" };
        var user = new User { OrganizationId = organization.Id, Name = "Viewer", Email = $"{Guid.NewGuid():N}@test.local", Role = UserRole.Viewer };
        var server = new Server { OrganizationId = organization.Id, Name = "Owned" };
        var foreign = new Server { OrganizationId = other.Id, Name = "Foreign" };
        var now = DateTimeOffset.UtcNow;
        KellaEvent Heartbeat(Server source, DateTimeOffset ts, string cpu) => new()
        {
            OrganizationId = source.OrganizationId, ServerId = source.Id, Ts = ts,
            Module = "server", Type = EventTypes.ServerHeartbeat,
            Attrs = new() { ["cpuPct"] = cpu, ["memPct"] = "NaN", ["diskPct"] = "110" },
        };
        db.AddRange(organization, other, server, foreign,
            Heartbeat(server, now.AddMinutes(-1), "45.5"), Heartbeat(server, now.AddMinutes(-2), "0"),
            Heartbeat(server, now.AddHours(-25), "80"), Heartbeat(foreign, now.AddMinutes(-1), "99"));
        db.Events.Add(new KellaEvent
        {
            OrganizationId = organization.Id, ServerId = server.Id, Ts = now.AddMinutes(-1),
            Module = "server", Type = EventTypes.PackageUpdates,
            Attrs = new() { ["total"] = "10", ["security"] = "3" },
        });
        await db.SaveChangesAsync();
        await SignInAsync(client, scope.ServiceProvider, user);

        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/api/servers/{foreign.Id}/metrics")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/api/servers/{foreign.Id}/package-updates")).StatusCode);
        var updates = await client.GetFromJsonAsync<PackageUpdateSummary>($"/api/servers/{server.Id}/package-updates");
        Assert.NotNull(updates);
        Assert.Equal(10u, updates.Total);
        Assert.Equal(3u, updates.Security);
        var metrics = await client.GetFromJsonAsync<HostMetrics[]>($"/api/servers/{server.Id}/metrics");
        Assert.NotNull(metrics);
        Assert.Collection(metrics, first => Assert.Equal(0d, first.CpuPct), second =>
        {
            Assert.Equal(45.5d, second.CpuPct);
            Assert.Null(second.MemPct);
            Assert.Null(second.DiskPct);
        });
    }

    [Theory]
    [InlineData(false, "reject", HttpStatusCode.NoContent, ActionStatus.Rejected, "action.rejected")]
    [InlineData(true, "reject", HttpStatusCode.Gone, ActionStatus.Expired, "action.expired")]
    [InlineData(true, "approve", HttpStatusCode.Gone, ActionStatus.Expired, "action.expired")]
    public async Task Pending_action_rejection_and_expiry_are_audited_once(bool expired, string operation,
        HttpStatusCode response, ActionStatus status, string verb)
    {
        using var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var organization = new Organization { Name = "Action decision" };
        var user = new User { OrganizationId = organization.Id, Name = "Responder", Email = $"{Guid.NewGuid():N}@test.local", Role = UserRole.Responder };
        var action = new KellaAction
        {
            OrganizationId = organization.Id, ServerId = Guid.NewGuid(), Kind = "hold_sender",
            Mode = ActionMode.Approval, Status = ActionStatus.PendingApproval,
            ExpiresAt = DateTimeOffset.UtcNow.AddHours(expired ? -1 : 1),
        };
        db.AddRange(organization, action);
        await db.SaveChangesAsync();
        await SignInAsync(client, scope.ServiceProvider, user);
        var path = $"/api/actions/{action.Id}/{operation}";
        Assert.Equal(response, (await client.PostAsync(path, null)).StatusCode);
        Assert.Equal(response, (await client.PostAsync(path, null)).StatusCode);
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organization.Id);
        db.ChangeTracker.Clear();
        Assert.Equal(status, (await db.Actions.SingleAsync(a => a.Id == action.Id)).Status);
        Assert.Equal(1, await db.AuditLog.CountAsync(a => a.Target == $"action:{action.Id}" && a.Verb == verb));
        Assert.False(await db.AgentCommands.AnyAsync(c => c.ActionId == action.Id));
    }

    [Fact]
    public async Task Scheduled_expiry_only_updates_due_pending_actions_in_active_organizations()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var active = new Organization { Name = "Active expiry" };
        var disabled = new Organization { Name = "Disabled expiry", DisabledAt = DateTimeOffset.UtcNow };
        var now = DateTimeOffset.UtcNow;
        KellaAction Action(Organization org, ActionStatus status, DateTimeOffset? expiresAt) => new()
        {
            OrganizationId = org.Id, ServerId = Guid.NewGuid(), Kind = "hold_sender",
            Mode = ActionMode.Approval, Status = status, ExpiresAt = expiresAt,
        };
        var due = Action(active, ActionStatus.PendingApproval, now.AddMinutes(-1));
        var future = Action(active, ActionStatus.PendingApproval, now.AddHours(1));
        var undated = Action(active, ActionStatus.PendingApproval, null);
        var queued = Action(active, ActionStatus.Queued, now.AddMinutes(-1));
        var disabledAction = Action(disabled, ActionStatus.PendingApproval, now.AddMinutes(-1));
        db.AddRange(active, disabled, due, future, undated, queued, disabledAction);
        await db.SaveChangesAsync();

        var service = ActivatorUtilities.CreateInstance<PendingActionExpiryService>(_factory.Services);
        await service.ExpireOnceAsync(CancellationToken.None);
        await service.ExpireOnceAsync(CancellationToken.None);
        db.ChangeTracker.Clear();
        var states = await db.Actions.IgnoreQueryFilters().ToDictionaryAsync(a => a.Id, a => a.Status);
        Assert.Equal(ActionStatus.Expired, states[due.Id]);
        Assert.Equal(ActionStatus.PendingApproval, states[future.Id]);
        Assert.Equal(ActionStatus.PendingApproval, states[undated.Id]);
        Assert.Equal(ActionStatus.Queued, states[queued.Id]);
        Assert.Equal(ActionStatus.PendingApproval, states[disabledAction.Id]);
        var audit = Assert.Single(await db.AuditLog.IgnoreQueryFilters()
            .Where(a => a.Target == $"action:{due.Id}").ToListAsync());
        Assert.Equal("action.expired", audit.Verb);
        Assert.Equal("system", audit.ActorType);
        Assert.False(await db.AgentCommands.AnyAsync(c => c.ActionId == due.Id));
    }

    [Theory]
    [InlineData(UserRole.Viewer, "reject", HttpStatusCode.Forbidden)]
    [InlineData(UserRole.Viewer, "revert", HttpStatusCode.Forbidden)]
    [InlineData(UserRole.Viewer, "approve", HttpStatusCode.Forbidden)]
    [InlineData(UserRole.Viewer, "release", HttpStatusCode.Forbidden)]
    [InlineData(UserRole.Responder, "approve", HttpStatusCode.NoContent)]
    [InlineData(UserRole.Admin, "approve", HttpStatusCode.NoContent)]
    [InlineData(UserRole.Owner, "approve", HttpStatusCode.NoContent)]
    public async Task Action_mutation_requires_responder(UserRole role, string operation, HttpStatusCode expected)
    {
        var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "Permission test" };
        var user = new User { OrganizationId = org.Id, Name = "User", Email = $"{Guid.NewGuid()}@test.local", Role = role };
        var server = new Server { OrganizationId = org.Id, Name = "Permission test server" };
        var action = new KellaAction { OrganizationId = org.Id, ServerId = server.Id, Kind = "hold_sender", Mode = ActionMode.Approval, Status = ActionStatus.PendingApproval, ExpiresAt = DateTimeOffset.UtcNow.AddHours(1), Params = new() { ["sender"] = "test@example.com" } };
        db.AddRange(org, user, server, action);
        await db.SaveChangesAsync();
        await SignInAsync(client, scope.ServiceProvider, user);
        var result = await client.PostAsync($"/api/actions/{action.Id}/{operation}", null);
        Assert.Equal(expected, result.StatusCode);
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org.Id);
        db.ChangeTracker.Clear();
        var saved = await db.Actions.SingleAsync(a => a.Id == action.Id);
        Assert.Equal(expected == HttpStatusCode.Forbidden ? ActionStatus.PendingApproval : ActionStatus.Queued, saved.Status);
        Assert.Equal(expected == HttpStatusCode.Forbidden ? 0 : 1, await db.AgentCommands.CountAsync(c => c.ActionId == action.Id));
    }

    [Fact]
    public async Task Tenant_assets_cannot_reference_another_organizations_server()
    {
        var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "Tenant test" };
        var tenant = new Tenant { OrganizationId = org.Id, Name = "Customer" };
        var otherOrg = new Organization { Name = "Other org" };
        var other = new Server { OrganizationId = otherOrg.Id, Name = "Other server" };
        var user = new User { OrganizationId = org.Id, Name = "Admin", Email = $"{Guid.NewGuid()}@test.local", Role = UserRole.Admin };
        db.AddRange(org, otherOrg, tenant, other, user);
        await db.SaveChangesAsync();
        await SignInAsync(client, scope.ServiceProvider, user);
        var response = await client.PostAsJsonAsync($"/api/tenants/{tenant.Id}/assets", new AssetInput(other.Id, "Mailbox", "bill@example.com"));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        await SignInAsync(client, scope.ServiceProvider, new User { OrganizationId = other.OrganizationId, Name = "Other", Email = "other@test.local", Role = UserRole.Admin });
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/api/tenants/{tenant.Id}")).StatusCode);
    }

    [Theory]
    [InlineData("/api/tenants")]
    [InlineData("/api/settings/alerts")]
    public async Task Viewer_cannot_change_management_settings(string path)
    {
        var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var orgId = await db.Organizations.Select(o => o.Id).FirstAsync();
        var user = new User { OrganizationId = orgId, Name = "Viewer", Email = "viewer@test.local", Role = UserRole.Viewer };
        await SignInAsync(client, scope.ServiceProvider, user);
        var result = path.EndsWith("alerts", StringComparison.Ordinal)
            ? await client.PutAsJsonAsync(path, new AlertSettingsInput([]))
            : await client.PostAsJsonAsync(path, new TenantInput("New customer", null, null, null, null));
        Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
    }

    [Fact]
    public async Task Ssh_rule_parameters_are_validated_and_limited_to_the_admins_organization()
    {
        const string path = "/api/settings/actions/rules/ssh.bruteforce/parameters";
        using var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "SSH policy owner" };
        var other = new Organization { Name = "Other SSH policy owner" };
        db.AddRange(org, other);
        await db.SaveChangesAsync();
        User Account(Organization owner, UserRole role) => new()
        {
            OrganizationId = owner.Id, Name = "SSH settings", Email = $"{Guid.NewGuid():N}@test.local", Role = role,
        };
        var parameters = new SshRuleParameters(3, 2, 120);
        await SignInAsync(client, scope.ServiceProvider, Account(org, UserRole.Viewer));
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PutAsJsonAsync(path, parameters)).StatusCode);
        await SignInAsync(client, scope.ServiceProvider, Account(org, UserRole.Admin));
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsJsonAsync(path, parameters with { WindowMinutes = 121 })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsJsonAsync(path, parameters)).StatusCode);
        Assert.Equal(parameters, await client.GetFromJsonAsync<SshRuleParameters>(path));
        await SignInAsync(client, scope.ServiceProvider, Account(other, UserRole.Admin));
        Assert.Equal(SshRuleParameters.Default, await client.GetFromJsonAsync<SshRuleParameters>(path));
    }

    [Fact]
    public async Task New_dashboard_reads_are_org_scoped_and_enrollment_watches_the_matching_key()
    {
        var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var orgId = await db.Organizations.Select(o => o.Id).FirstAsync();
        var user = new User { OrganizationId = orgId, Name = "Admin", Email = "admin@test.local", Role = UserRole.Admin };
        await SignInAsync(client, scope.ServiceProvider, user);
        var otherId = Guid.NewGuid();
        var hidden = new Tenant { OrganizationId = otherId, Name = "Other customer" };
        var otherKey = new EnrollmentKey { OrganizationId = otherId, KeyHash = "other-key" };
        var ownKey = new EnrollmentKey { OrganizationId = orgId, KeyHash = "own-key", UsesLeft = 1, ExpiresAt = DateTimeOffset.UtcNow.AddHours(1) };
        db.AddRange(hidden, otherKey, ownKey);
        foreach (var module in new[] { "mail", "web", "voice" })
            db.Events.Add(new KellaEvent { OrganizationId = otherId, ServerId = Guid.NewGuid(), Module = module, Type = "other-secret", Ts = DateTimeOffset.UtcNow });
        await db.SaveChangesAsync();
        foreach (var module in new[] { "mail", "web", "voice" })
            Assert.DoesNotContain("other-secret", await client.GetStringAsync($"/api/guards/{module}"));
        Assert.DoesNotContain("Other customer", await client.GetStringAsync("/api/tenants"));
        Assert.Equal(HttpStatusCode.NotFound, (await client.PutAsJsonAsync($"/api/tenants/{hidden.Id}", new TenantInput("Changed", null, null, null, null))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsJsonAsync($"/api/tenants/{hidden.Id}/assets", new AssetInput(Guid.NewGuid(), "Mailbox", "x@test.local"))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/api/servers/enrollment-keys/{otherKey.Id}/server")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.GetAsync($"/api/servers/enrollment-keys/{ownKey.Id}/server")).StatusCode);
        // An unrelated enrollment cannot complete this install command's detection flow.
        var server = new Server { OrganizationId = orgId, Name = "Matching server" };
        db.Servers.Add(server);
        db.AuditLog.Add(new AuditEntry { OrganizationId = orgId, ActorType = "agent", ActorId = server.Id.ToString(), Verb = "server.enrolled", Target = $"server:{server.Id}", DataJson = System.Text.Json.JsonSerializer.Serialize(new { enrollmentKeyId = ownKey.Id }) });
        await db.SaveChangesAsync();
        var found = await client.GetFromJsonAsync<ServerListItem>($"/api/servers/enrollment-keys/{ownKey.Id}/server");
        Assert.Equal(server.Id, found!.Id);
    }

    [Theory]
    [InlineData("mail", "user", "BILL@Example.COM", AssetKind.Mailbox, "bill@example.com")]
    [InlineData("mail", "sender", "bill@example.com", AssetKind.Domain, "example.com")]
    [InlineData("web", "site", "Shop.Example.com.", AssetKind.Site, "shop.example.com")]
    [InlineData("voice", "trunk", "main", AssetKind.SipTrunk, "main")]
    public void Attribution_uses_only_matching_org_and_server(string module, string attribute, string value, AssetKind kind, string identifier)
    {
        var evt = new KellaEvent { OrganizationId = Guid.NewGuid(), ServerId = Guid.NewGuid(), Module = module, Type = "test", Attrs = new() { [attribute] = value } };
        var asset = new Asset { OrganizationId = evt.OrganizationId, ServerId = evt.ServerId, TenantId = Guid.NewGuid(), Kind = kind, Identifier = identifier };
        EventAttribution.Apply(evt, [asset]);
        Assert.Equal(asset.TenantId, evt.TenantId);
        Assert.Equal(asset.Id, evt.AssetId);
        evt.TenantId = evt.AssetId = null;
        asset.ServerId = Guid.NewGuid();
        EventAttribution.Apply(evt, [asset]);
        Assert.Null(evt.TenantId);
        asset.ServerId = evt.ServerId;
        asset.OrganizationId = Guid.NewGuid();
        EventAttribution.Apply(evt, [asset]);
        Assert.Null(evt.TenantId);
    }

    public void Dispose() => _factory.Dispose();
}
