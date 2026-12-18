using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Kella.Tests;

// Lite step L1: edition flag, /api/edition, and 404 for excluded groups in Lite.
public class EditionTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private HttpClient Client(string edition)
    {
        var configured = factory.WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:Postgres", "");
            b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
            b.UseSetting("Kella:Jwt:SecureCookies", "false");
            b.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
            b.UseSetting("Kella:Edition", edition);
        });
        return configured.CreateClient();
    }

    [Theory]
    [InlineData("/api/guards/mail")]            // Mail Guard
    [InlineData("/api/guards/voice")]           // Voice Guard
    [InlineData("/api/guards/infrastructure/database/00000000-0000-0000-0000-000000000001")] // Database guard
    [InlineData("/api/guards/infrastructure/container/00000000-0000-0000-0000-000000000001")] // Docker guard
    [InlineData("/api/guards/infrastructure/kubernetes/00000000-0000-0000-0000-000000000001")] // Kubernetes guard
    [InlineData("/api/mail-security")]
    [InlineData("/api/graph/status")]           // Risk Map
    [InlineData("/api/settings/graph")]         // Risk Map settings
    [InlineData("/api/tenants")]                // tenants
    [InlineData("/api/workspaces")]             // workspaces
    public async Task Lite_returns_404_for_excluded_groups(string path)
    {
        using var client = Client("Lite");
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync(path)).StatusCode);
    }

    [Fact]
    public async Task Edition_endpoint_reports_lite_and_full()
    {
        using var lite = Client("Lite");
        var liteBody = await lite.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/edition");
        Assert.Equal("lite", liteBody.GetProperty("edition").GetString());

        using var full = Client("Full");
        var fullBody = await full.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/edition");
        Assert.Equal("full", fullBody.GetProperty("edition").GetString());
    }

    [Fact]
    public async Task Full_edition_keeps_excluded_groups_reachable()
    {
        using var client = Client("Full");
        // Dev-org bypass is on in Development, so the tenant list answers.
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/tenants")).StatusCode);
    }

    [Fact]
    public async Task Lite_keeps_byok_ai_reachable()
    {
        // AI is bring-your-own-key in Lite: settings and incident analysis are
        // available, core protection never depends on them.
        using var client = Client("Lite");
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/settings/ai")).StatusCode);
    }

    [Fact]
    public async Task Lite_keeps_server_guard_reachable()
    {
        using var client = Client("Lite");
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/servers")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/overview")).StatusCode);
    }
}
