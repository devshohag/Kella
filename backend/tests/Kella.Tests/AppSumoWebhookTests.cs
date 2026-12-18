using System.Net;
using System.Text;
using System.Text.Json;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Licensing;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

// Lite step L6: AppSumo webhook signature, idempotency and license lifecycle.
public class AppSumoWebhookTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private const string ApiKey = "test-appsumo-api-key";
    private readonly WebApplicationFactory<Program> _factory = factory.WithWebHostBuilder(b =>
    {
        b.UseEnvironment("Development");
        b.UseSetting("ConnectionStrings:Postgres", "");
        b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
        b.UseSetting("Kella:Jwt:SecureCookies", "false");
        b.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
        b.UseSetting("Kella:Edition", "Lite");
        b.UseSetting("Kella:AppSumo:ApiKey", ApiKey);
    });

    private async Task<HttpResponseMessage> SendAsync(object payload, string? signature = null, long? timestamp = null)
    {
        var body = JsonSerializer.Serialize(payload);
        var ts = (timestamp ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds()).ToString();
        var sig = signature ?? AppSumoSignature.Sign(ApiKey, ts, Encoding.UTF8.GetBytes(body));
        using var client = _factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/appsumo/webhook")
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
        request.Headers.Add("X-Appsumo-Timestamp", ts);
        request.Headers.Add("X-Appsumo-Signature", sig);
        request.Headers.Add("X-Kella-Request", "1");
        return await client.SendAsync(request);
    }

    private static object Payload(Guid key, string evt, int tier = 2, bool test = false) => new
    {
        license_key = key, @event = evt, tier, test,
        created_at = DateTimeOffset.UtcNow.AddMinutes(-1),
        event_timestamp = DateTimeOffset.UtcNow,
        license_status = evt == "deactivate" ? "deactivated" : "active",
    };

    [Fact]
    public async Task Bad_signature_and_stale_timestamp_are_rejected()
    {
        var key = Guid.NewGuid();
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await SendAsync(Payload(key, "activate"), signature: new string('0', 64))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await SendAsync(Payload(key, "activate"),
                timestamp: DateTimeOffset.UtcNow.AddMinutes(-10).ToUnixTimeSeconds())).StatusCode);
    }

    [Fact]
    public async Task Test_event_returns_success_without_creating_a_license()
    {
        var key = Guid.NewGuid();
        var response = await SendAsync(Payload(key, "activate", test: true));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        Assert.False(await db.AppSumoLicenses.AnyAsync(l => l.LicenseKey == key));
    }

    [Fact]
    public async Task Lifecycle_events_apply_and_replays_are_idempotent()
    {
        var key = Guid.NewGuid();
        foreach (var evt in new[] { "purchase", "activate", "upgrade", "downgrade", "deactivate", "activate" })
            Assert.Equal(HttpStatusCode.OK, (await SendAsync(Payload(key, evt, tier: evt == "upgrade" ? 3 : 2))).StatusCode);

        // Exact replay of the last payload shape with same created_at is a duplicate, still 200.
        var replay = Payload(key, "activate");
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(replay)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(replay)).StatusCode);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var license = await db.AppSumoLicenses.SingleAsync(l => l.LicenseKey == key);
        Assert.Equal("active", license.Status);
        Assert.Null(license.DeactivatedAt);
        Assert.Equal(2, license.Tier);
    }

    [Fact]
    public async Task Deactivate_starts_grace_and_agent_events_stop_after_seven_days()
    {
        var key = Guid.NewGuid();
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(Payload(key, "activate"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(Payload(key, "deactivate"))).StatusCode);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var orgId = await db.Organizations.OrderBy(o => o.CreatedAt).Select(o => o.Id).FirstAsync();
        var license = await db.AppSumoLicenses.SingleAsync(l => l.LicenseKey == key);
        license.OrganizationId = orgId;
        await db.SaveChangesAsync();

        var service = scope.ServiceProvider.GetRequiredService<AppSumoLicenseService>();
        var now = DateTimeOffset.UtcNow;
        Assert.True(await service.AcceptsAgentEventsAsync(orgId, now.AddDays(6)));
        Assert.False(await service.AcceptsAgentEventsAsync(orgId, now.AddDays(8)));
        Assert.NotNull(await service.DeactivatedLicenseAsync(orgId));
    }
}
