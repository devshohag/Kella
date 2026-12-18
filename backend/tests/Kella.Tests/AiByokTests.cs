using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Kella.Infrastructure.Ai;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace Kella.Tests;

// Lite BYOK AI: provider validation, key encryption, MCP read-only tools.
// No real provider keys are used anywhere in these tests.
public sealed class AiByokTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    [Theory]
    [InlineData("openrouter", "openai/gpt-5-mini", null, true)]
    [InlineData("openrouter", "bad model!", null, false)]
    [InlineData("custom", "gpt-5-mini", "https://llm.example.com/v1", true)]
    [InlineData("custom", "gpt-5-mini", "http://llm.example.com/v1", false)] // HTTPS only
    [InlineData("custom", "gpt-5-mini", "https://user:pass@llm.example.com/v1", false)]
    [InlineData("custom", "gpt-5-mini", null, false)]
    [InlineData("anthropic", "claude-haiku-5-5", null, true)]
    [InlineData("unknown", "x", null, false)]
    public void Provider_validation(string provider, string model, string? baseUrl, bool valid) =>
        Assert.Equal(valid, AiProviderSettings.IsValid(provider, model, baseUrl));

    [Fact]
    public void Key_cipher_roundtrips_and_is_org_scoped()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Kella:Ai:KeyEncryptionKey"] = Convert.ToBase64String(new byte[32]),
        }).Build();
        var cipher = new AiKeyCipher(config);
        var org = Guid.NewGuid();
        var envelope = cipher.Encrypt(org, "openrouter", "sk-test-not-real");
        Assert.DoesNotContain("sk-test-not-real", envelope);
        Assert.Equal("sk-test-not-real", cipher.Decrypt(org, "openrouter", envelope));
        Assert.Null(cipher.Decrypt(Guid.NewGuid(), "openrouter", envelope)); // wrong org
        Assert.Null(cipher.Decrypt(org, "openai", envelope)); // wrong provider
    }

    private HttpClient Client() => factory.WithWebHostBuilder(b =>
    {
        b.UseEnvironment("Development");
        b.UseSetting("ConnectionStrings:Postgres", "");
        b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
        b.UseSetting("Kella:Jwt:SecureCookies", "false");
        b.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
        b.UseSetting("Kella:Edition", "Lite");
    }).CreateClient();

    [Fact]
    public async Task Mcp_requires_token_and_lists_read_only_tools()
    {
        using var client = Client();
        var rpc = new { jsonrpc = "2.0", id = 1, method = "tools/list" };
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await client.PostAsJsonAsync("/mcp", rpc)).StatusCode);

        var created = await client.PostAsync("/api/settings/mcp/token", null);
        Assert.Equal(HttpStatusCode.OK, created.StatusCode);
        var token = (await created.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString();
        Assert.StartsWith("kella_mcp_", token);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = JsonContent.Create(rpc),
            Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token) },
        };
        var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        var tools = body.GetProperty("result").GetProperty("tools").EnumerateArray()
            .Select(t => t.GetProperty("name").GetString()!).ToArray();
        Assert.Equal(["list_servers", "list_monitors", "list_incidents"], tools);

        // Revoke: the same token must stop working.
        Assert.Equal(HttpStatusCode.NoContent,
            (await client.DeleteAsync("/api/settings/mcp/token")).StatusCode);
        using var retry = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = JsonContent.Create(rpc),
            Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token) },
        };
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(retry)).StatusCode);
    }

    [Fact]
    public async Task Ai_settings_never_return_the_key()
    {
        using var client = Client();
        var body = await client.GetFromJsonAsync<JsonElement>("/api/settings/ai");
        Assert.False(body.TryGetProperty("apiKey", out _));
        Assert.True(body.TryGetProperty("hasKey", out _));
        Assert.True(body.GetProperty("models").TryGetProperty("openrouter", out _));
        Assert.True(body.GetProperty("models").TryGetProperty("custom", out _));
    }
}
