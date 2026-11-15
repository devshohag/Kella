using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Kella.Api;
using Kella.Api.Auth;
using Kella.Core;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Graph;
using Kella.Infrastructure.Pipeline;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

/// <summary>
/// GRAPH-ROADMAP G3.8: the data behind the Risk Map screens — empty graph, flag off, restricted
/// viewer and the mailbox-compromise demo (incident → impact line → blast radius → evidence).
/// </summary>
public class GraphDemoScenarioTests
{
    private static WebApplicationFactory<Program> Factory() => new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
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

    private static async Task<HttpClient> ClientAsync(WebApplicationFactory<Program> factory, Guid org, UserRole role, Guid? tenant = null)
    {
        using var scope = factory.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var user = new User { OrganizationId = org, Email = $"demo-{Guid.NewGuid():N}@example.test", Name = "Demo", Role = role, TenantAccessId = tenant };
        var tokens = scope.ServiceProvider.GetRequiredService<AuthTokens>();
        var session = tokens.CreateSession(user);
        db.AddRange(user, session);
        await db.SaveChangesAsync();
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(user, session));
        return client;
    }

    [Fact]
    public async Task Mailbox_compromise_demo_runs_end_to_end_with_restricted_access_verified()
    {
        using var factory = Factory();
        using var optionsScope = factory.Services.CreateScope();
        var options = optionsScope.ServiceProvider.GetRequiredService<DbContextOptions<KellaDbContext>>();
        var f = await GraphAnalysisTests.SeedAsync(options);
        await GraphAnalysisTests.AttackAsync(f, f.Server1, EventTypes.MailAuthFailed, "198.51.100.66", 30, "alice@a.test");
        await factory.Services.GetRequiredService<GraphMaintenanceService>().ReconcileAsync(f.Org, "system", "demo", CancellationToken.None);

        // Detection: Alice's mailbox starts a spam burst and Mail Guard opens an incident for customer A.
        await factory.Services.GetRequiredService<RuleEngineService>().PersistMatchAsync(new KellaEvent
        {
            OrganizationId = f.Org, ServerId = f.Server1, TenantId = f.Tenants["A"], Ts = DateTimeOffset.UtcNow,
            Module = "mail", Type = EventTypes.MailMessageQueued,
        }, new RuleMatch("mail.outbound_spike", Severity.Critical, "Outbound email spike from alice@a.test", "150 messages in 10 minutes",
            new Dictionary<string, string> { ["sender"] = "alice@a.test" }, []));

        using var admin = await ClientAsync(factory, f.Org, UserRole.Owner);
        var incidents = await admin.GetFromJsonAsync<JsonElement>("/api/incidents?type=mail");
        var incidentId = incidents.EnumerateArray()
            .First(i => i.GetProperty("title").GetString()!.Contains("alice")).GetProperty("id").GetGuid();
        var detail = await admin.GetFromJsonAsync<JsonElement>($"/api/incidents/{incidentId}");
        var graph = detail.GetProperty("graph");
        Assert.Equal("1 of 3 customers on mail-01 affected; shared sending IP 203.0.113.11 not yet checked", graph.GetProperty("impact").GetString());
        var focus = graph.GetProperty("focus").GetGuid();

        // The Risk Map opens on the server; the mailbox's blast radius marks the other customers.
        var neighborhood = await admin.GetFromJsonAsync<JsonElement>($"/api/graph/nodes/{focus}/neighborhood?depth=2");
        var keys = neighborhood.GetProperty("nodes").EnumerateArray().Select(n => n.GetProperty("node").GetProperty("key").GetString()).ToList();
        Assert.Contains("alice@a.test", keys);
        Assert.Contains("198.51.100.66", keys);
        var alice = (await admin.GetFromJsonAsync<JsonElement[]>("/api/graph/nodes?type=Mailbox&search=alice"))!.Single().GetProperty("id").GetGuid();
        var blast = await admin.GetFromJsonAsync<JsonElement>($"/api/graph/nodes/{alice}/blast-radius");
        Assert.Equal(["Customer B", "Customer C"], blast.GetProperty("sharedSendingIps")[0].GetProperty("otherTenants")
            .EnumerateArray().Select(t => t.GetString()));

        // Evidence links used by the drill-down resolve for the same role.
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync($"/api/incidents?serverId={f.Server1}")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync("/api/incidents?search=198.51.100.66")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync("/api/guards/mail")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync("/api/audit?offset=0")).StatusCode);

        // Customer B's viewer sees only its own mailbox, cannot open Alice's node, and sees no other customer names.
        using var viewer = await ClientAsync(factory, f.Org, UserRole.Viewer, f.Tenants["B"]);
        Assert.Equal(["bob@b.test"], (await viewer.GetFromJsonAsync<JsonElement[]>("/api/graph/nodes?type=Mailbox&search="))!
            .Select(n => n.GetProperty("key").GetString()));
        Assert.Equal(HttpStatusCode.NotFound, (await viewer.GetAsync($"/api/graph/nodes/{alice}/blast-radius")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.GetAsync("/api/graph/status")).StatusCode);
        var bob = (await viewer.GetFromJsonAsync<JsonElement[]>("/api/graph/nodes?type=Mailbox&search=bob"))!.Single().GetProperty("id").GetGuid();
        var own = await viewer.GetFromJsonAsync<JsonElement>($"/api/graph/nodes/{bob}/blast-radius?depth=6");
        Assert.DoesNotContain("Customer A", own.GetRawText());
        Assert.DoesNotContain("Customer C", own.GetRawText());
    }

    [Fact]
    public async Task Flag_off_and_empty_graph_states_are_explicit()
    {
        using var factory = Factory();
        using var optionsScope = factory.Services.CreateScope();
        var options = optionsScope.ServiceProvider.GetRequiredService<DbContextOptions<KellaDbContext>>();
        var org = new Organization { Name = "Empty" };
        await using (var db = new KellaDbContext(options, new OrgContext()))
        {
            db.Add(org);
            await db.SaveChangesAsync();
        }
        using var admin = await ClientAsync(factory, org.Id, UserRole.Owner);
        Assert.False((await admin.GetFromJsonAsync<JsonElement>("/api/graph/status")).GetProperty("enabled").GetBoolean());
        foreach (var path in new[] { "/api/graph/nodes", "/api/graph/risk", "/api/graph/exposure", "/api/graph/campaigns" })
            Assert.Equal(HttpStatusCode.Conflict, (await admin.GetAsync(path)).StatusCode);

        Assert.Equal(HttpStatusCode.NoContent, (await admin.PutAsJsonAsync("/api/settings/graph", new { enabled = true })).StatusCode);
        Assert.Empty((await admin.GetFromJsonAsync<JsonElement[]>("/api/graph/nodes"))!);
        var risk = await admin.GetFromJsonAsync<JsonElement>("/api/graph/risk");
        Assert.Equal(0, risk.GetProperty("total").GetInt32());
        Assert.Equal(JsonValueKind.String, risk.GetProperty("computedAt").ValueKind);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/api/graph/nodes/{Guid.NewGuid()}/neighborhood")).StatusCode);
    }
}
