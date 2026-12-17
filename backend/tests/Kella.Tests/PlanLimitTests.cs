using System.Net;
using System.Net.Http.Json;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

// Lite step L2: plan limits block new additions only, never existing protection.
public class PlanLimitTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly WebApplicationFactory<Program> _factory = factory.WithWebHostBuilder(b =>
    {
        b.UseEnvironment("Development");
        b.UseSetting("ConnectionStrings:Postgres", "");
        b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
        b.UseSetting("Kella:Jwt:SecureCookies", "false");
        b.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
        b.UseSetting("Kella:Edition", "Lite");
    });

    private async Task<Guid> OrgIdAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        return await db.Organizations.OrderBy(o => o.CreatedAt).Select(o => o.Id).FirstAsync();
    }

    private HttpClient Client()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Kella-Request", "1");
        return client;
    }

    [Fact]
    public async Task Fourth_server_is_blocked_at_tier1_but_existing_servers_keep_working()
    {
        var orgId = await OrgIdAsync();
        using (var scope = _factory.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            for (var i = 0; i < 3; i++)
                db.Servers.Add(new Server { OrganizationId = orgId, Name = $"srv-{i}-{Guid.NewGuid():N}" });
            await db.SaveChangesAsync();
        }
        using var client = Client();
        var response = await client.PostAsync("/api/servers/enrollment-keys", null);
        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        Assert.Equal("plan_limit", body.GetProperty("error").GetString());
        Assert.Equal(3, body.GetProperty("limit").GetInt32());

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/servers")).StatusCode);
        var plan = await client.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/plan");
        Assert.Equal(1, plan.GetProperty("tier").GetInt32());
        Assert.Equal(3, plan.GetProperty("usage").GetProperty("servers").GetInt32());
    }

    [Fact]
    public async Task Second_member_is_blocked_at_tier1()
    {
        using var client = Client();
        var response = await client.PostAsJsonAsync("/api/users",
            new MemberInput($"member-{Guid.NewGuid():N}@test.local", "Member", "Viewer", "correct-horse-battery"));
        // The seeded owner already fills the single Tier 1 seat.
        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        Assert.Equal("members", body.GetProperty("resource").GetString());
    }

    [Fact]
    public async Task Monitor_check_uses_tier_limit()
    {
        var orgId = await OrgIdAsync();
        using var scope = _factory.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
        var plans = scope.ServiceProvider.GetRequiredService<PlanLimitService>();
        Assert.True((await plans.CheckMonitorAsync(orgId, 9)).Allowed);
        Assert.False((await plans.CheckMonitorAsync(orgId, 10)).Allowed);
    }

    [Fact]
    public async Task Retention_deletes_events_older_than_plan_history()
    {
        var orgId = await OrgIdAsync();
        var serverId = Guid.NewGuid();
        using (var scope = _factory.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            if (!await db.PlanLimits.AnyAsync(p => p.OrganizationId == orgId))
                db.PlanLimits.Add(new PlanLimits { OrganizationId = orgId, RetentionDays = 14 });
            db.Events.Add(new KellaEvent
            {
                OrganizationId = orgId, ServerId = serverId, Ts = DateTimeOffset.UtcNow.AddDays(-20),
                Module = "server", Type = "server.heartbeat",
            });
            db.Events.Add(new KellaEvent
            {
                OrganizationId = orgId, ServerId = serverId, Ts = DateTimeOffset.UtcNow.AddDays(-1),
                Module = "server", Type = "server.heartbeat",
            });
            await db.SaveChangesAsync();
        }

        var retention = _factory.Services.GetRequiredService<PlanRetentionService>();
        await retention.CheckOnceAsync();

        using var verify = _factory.Services.CreateScope();
        verify.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
        var verifyDb = verify.ServiceProvider.GetRequiredService<KellaDbContext>();
        var remaining = await verifyDb.Events.Where(e => e.ServerId == serverId).ToListAsync();
        Assert.Single(remaining);
        Assert.True(remaining[0].Ts > DateTimeOffset.UtcNow.AddDays(-14));
    }
}
