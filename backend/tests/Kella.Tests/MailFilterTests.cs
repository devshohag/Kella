using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Kella.Api;
using Kella.Api.Auth;
using Kella.Api.Endpoints;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Rules;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

public class MailFilterTests
{
    public static WebApplicationFactory<Program> Factory() => new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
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

    public static Dictionary<string, string> Verdict(string recipient = "alice@example.test") => new()
    {
        ["schema"] = "1", ["adapter"] = "fixture", ["messageId"] = "m1", ["revision"] = "r1",
        ["recipient"] = recipient, ["sender"] = "billing@vendor.test", ["subject"] = "Invoice",
        ["direction"] = "incoming", ["verdict"] = "quarantined", ["category"] = "phishing",
        ["score"] = "9", ["reasons"] = """[{"code":"URL_REPUTATION","score":9,"description":"Known phishing domain"}]""", ["state"] = "held",
    };

    public static Dictionary<string, string> Health() => new()
    {
        ["schema"] = "1", ["adapter"] = "fixture", ["status"] = "available",
        ["capabilities"] = "verdicts,quarantine,release,policy", ["policyVersion"] = "p1", ["spamThreshold"] = "5", ["rejectThreshold"] = "12",
    };

    public static async Task<HttpClient> UserClient(WebApplicationFactory<Program> factory, Guid org, UserRole role, Guid? customer = null)
    {
        using var scope = factory.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var user = new User { OrganizationId = org, Email = $"filter-{Guid.NewGuid():N}@example.test", Name = "Filter operator", Role = role, TenantAccessId = customer };
        var tokens = scope.ServiceProvider.GetRequiredService<AuthTokens>();
        var session = tokens.CreateSession(user);
        db.AddRange(user, session);
        await db.SaveChangesAsync();
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(user, session));
        client.DefaultRequestHeaders.Add("X-Kella-Request", "1");
        return client;
    }

    [Fact]
    public void Contract_and_alert_rules_reject_private_fields_and_invalid_scores()
    {
        var row = Verdict();
        Assert.True(MailFilterEvents.Valid(EventTypes.MailFilterVerdict, row));
        foreach (var (key, value) in new[] { ("body", "private"), ("score", "NaN"), ("recipient", "Name <a@b.test>"),
            ("revision", "../invalid"), ("reasons", """[{"code":"x","score":1,"description":"valid","body":"private"}]""") })
        {
            var invalid = new Dictionary<string, string>(row) { [key] = value };
            Assert.False(MailFilterEvents.Valid(EventTypes.MailFilterVerdict, invalid));
        }
        var health = new MailFilterHealthRule();
        var e = new KellaEvent { Module = "mail", Type = EventTypes.MailFilterHealth, Attrs = Health() };
        Assert.True(health.Evaluate(e)!.IsRecovery);
        e.Attrs["status"] = "unavailable";
        Assert.False(health.Evaluate(e)!.IsRecovery);
        var volume = new MailFilterVolumeRule(2);
        e = new KellaEvent { Module = "mail", Type = EventTypes.MailFilterVerdict, Ts = DateTimeOffset.UtcNow, Attrs = row };
        Assert.Null(volume.Evaluate(e));
        Assert.NotNull(volume.Evaluate(e));
    }

    [Fact]
    public async Task Ingest_scopes_reports_and_enforces_signed_approved_release_and_policy()
    {
        using var factory = Factory();
        using var agent = factory.CreateClient();
        var enrollment = await agent.PostAsJsonAsync("/api/agent/enroll",
            new EnrollRequest(DatabaseSeeder.DevEnrollmentKey, "filter-fixture", "Ubuntu", 2, 2048, "192.0.2.10", "test"));
        enrollment.EnsureSuccessStatusCode();
        var identity = (await enrollment.Content.ReadFromJsonAsync<EnrollResponse>())!;
        agent.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", identity.AgentToken);
        agent.DefaultRequestHeaders.Add("X-Kella-Command-Version", "2");
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var server = await db.Servers.IgnoreQueryFilters().SingleAsync(s => s.Id == identity.ServerId);
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(server.OrganizationId);
        var customer = new Tenant { OrganizationId = server.OrganizationId, Name = "Alice customer" };
        var other = new Tenant { OrganizationId = server.OrganizationId, Name = "Bob customer" };
        db.AddRange(customer, other,
            new Asset { OrganizationId = server.OrganizationId, TenantId = customer.Id, ServerId = server.Id, Kind = AssetKind.Mailbox, Identifier = "alice@example.test" },
            new Asset { OrganizationId = server.OrganizationId, TenantId = other.Id, ServerId = server.Id, Kind = AssetKind.Mailbox, Identifier = "bob@example.test" });
        var foreignOrg = new Organization { Name = "Other organization" };
        db.Add(foreignOrg);
        await db.SaveChangesAsync();
        var now = DateTimeOffset.UtcNow.AddSeconds(-1);
        AgentEventDto Event(string id, string type, Dictionary<string, string> attrs) => new(id, now, "mail", type, "info", null, attrs);
        var batch = new EventBatch("test", server.Id, now, [
            Event("health", EventTypes.MailFilterHealth, Health()),
            Event("alice", EventTypes.MailFilterVerdict, Verdict()),
            Event("bob", EventTypes.MailFilterVerdict, Verdict("bob@example.test")),
        ]);
        (await agent.PostAsJsonAsync("/api/agent/events", batch)).EnsureSuccessStatusCode();
        var duplicate = await agent.PostAsJsonAsync("/api/agent/events", batch);
        Assert.Equal(0, (await duplicate.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accepted").GetInt32());
        var privateAttrs = Verdict();
        privateAttrs["body"] = "must-not-leave-mail-system";
        Assert.Equal(HttpStatusCode.BadRequest, (await agent.PostAsJsonAsync("/api/agent/events",
            batch with { Events = [Event("private", EventTypes.MailFilterVerdict, privateAttrs)] })).StatusCode);
        using var admin = await UserClient(factory, server.OrganizationId, UserRole.Admin);
        using var viewer = await UserClient(factory, server.OrganizationId, UserRole.Viewer, customer.Id);
        using var responder = await UserClient(factory, server.OrganizationId, UserRole.Responder);
        using var scopedOwner = await UserClient(factory, server.OrganizationId, UserRole.Owner, customer.Id);
        using var foreign = await UserClient(factory, foreignOrg.Id, UserRole.Owner);
        var observed = (await admin.GetFromJsonAsync<JsonElement>("/api/mail-security")).GetProperty("messages").EnumerateArray().ToArray();
        Assert.Equal(2, observed.Length);
        var alice = observed.Single(e => e.GetProperty("attrs").GetProperty("recipient").GetString() == "alice@example.test");
        var bob = observed.Single(e => e.GetProperty("attrs").GetProperty("recipient").GetString() == "bob@example.test");
        var id = alice.GetProperty("id").GetGuid();
        var own = await viewer.GetFromJsonAsync<JsonElement>("/api/mail-security");
        Assert.Single(own.GetProperty("messages").EnumerateArray());
        Assert.Empty(own.GetProperty("filters").EnumerateArray());
        Assert.Equal(HttpStatusCode.NotFound, (await viewer.GetAsync($"/api/mail-security/messages/{bob.GetProperty("id").GetGuid()}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await foreign.GetAsync($"/api/mail-security/messages/{id}")).StatusCode);
        var report = await viewer.GetStringAsync("/api/mail-security/report.csv");
        Assert.Contains("alice@example.test", report);
        Assert.DoesNotContain("bob@example.test", report);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsync($"/api/mail-security/messages/{id}/release", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await responder.PostAsync($"/api/mail-security/messages/{id}/release", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await scopedOwner.PostAsync($"/api/mail-security/messages/{id}/release", null)).StatusCode);
        var request = await admin.PostAsync($"/api/mail-security/messages/{id}/release", null);
        request.EnsureSuccessStatusCode();
        var action = (await request.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsync($"/api/mail-security/messages/{id}/release", null)).StatusCode);
        Assert.Empty((await agent.GetFromJsonAsync<JsonElement[]>("/api/agent/commands"))!);
        Assert.Equal(HttpStatusCode.Forbidden, (await responder.PostAsJsonAsync($"/api/actions/{action}/approve", new { confirmDestructive = true })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await admin.PostAsJsonAsync($"/api/actions/{action}/approve", new { confirmDestructive = false })).StatusCode);
        (await admin.PostAsJsonAsync($"/api/actions/{action}/approve", new { confirmDestructive = true })).EnsureSuccessStatusCode();
        var command = Assert.Single((await agent.GetFromJsonAsync<JsonElement[]>("/api/agent/commands"))!);
        Assert.Equal(ActionKinds.ReleaseFilterMessage, command.GetProperty("kind").GetString());
        Assert.False(string.IsNullOrEmpty(command.GetProperty("signature").GetString()));
        Assert.Equal("alice@example.test", command.GetProperty("params").GetProperty("recipient").GetString());
        var health = await db.Events.AsNoTracking().SingleAsync(e => e.ServerId == server.Id && e.Type == EventTypes.MailFilterHealth);
        var policy = await admin.PostAsJsonAsync($"/api/mail-security/filters/{health.Id}/policy", new MailFilterPolicyInput("p1", 6, 13));
        policy.EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync($"/api/mail-security/filters/{health.Id}/policy",
            new MailFilterPolicyInput("p1", 15, 10))).StatusCode);
        var changed = Verdict();
        changed["state"] = "released";
        changed["revision"] = "r2";
        var update = Event("changed", EventTypes.MailFilterVerdict, changed) with { Ts = DateTimeOffset.UtcNow };
        (await agent.PostAsJsonAsync("/api/agent/events", batch with { Events = [update] })).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsync($"/api/mail-security/messages/{id}/release", null)).StatusCode);
        Assert.True(await db.AuditLog.AnyAsync(a => a.Verb == "mail-filter.action.requested"));
        var unavailable = Health();
        unavailable["status"] = "unavailable";
        (await agent.PostAsJsonAsync("/api/agent/events", batch with { Events = [
            Event("filter-down", EventTypes.MailFilterHealth, unavailable) with { Ts = DateTimeOffset.UtcNow }] })).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsync($"/api/mail-security/messages/{bob.GetProperty("id").GetGuid()}/release", null)).StatusCode);
        var readOnly = Health();
        readOnly["capabilities"] = "verdicts,quarantine";
        (await agent.PostAsJsonAsync("/api/agent/events", batch with { Events = [
            Event("read-only", EventTypes.MailFilterHealth, readOnly) with { Ts = DateTimeOffset.UtcNow }] })).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsync($"/api/mail-security/messages/{bob.GetProperty("id").GetGuid()}/release", null)).StatusCode);
    }

    [Theory]
    [InlineData("incoming", "alice@example.test")]
    [InlineData("outgoing", "billing@vendor.test")]
    public void Attribution_uses_the_local_side_of_the_message(string direction, string mailbox)
    {
        var evt = new KellaEvent { OrganizationId = Guid.NewGuid(), ServerId = Guid.NewGuid(), Module = "mail",
            Type = EventTypes.MailFilterVerdict, Attrs = Verdict() };
        evt.Attrs["direction"] = direction;
        var asset = new Asset { OrganizationId = evt.OrganizationId, ServerId = evt.ServerId,
            Kind = AssetKind.Mailbox, Identifier = mailbox, TenantId = Guid.NewGuid(), WorkspaceId = Guid.NewGuid() };
        EventAttribution.Apply(evt, [asset]);
        Assert.Equal(asset.Id, evt.AssetId);
        Assert.Equal(asset.TenantId, evt.TenantId);
        Assert.Equal(asset.WorkspaceId, evt.WorkspaceId);
    }
}
