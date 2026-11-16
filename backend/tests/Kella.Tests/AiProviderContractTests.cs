using System.Text.Json;
using Kella.Infrastructure.Ai;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;

namespace Kella.Tests;

public sealed class AiProviderContractTests
{
    [Theory]
    [InlineData("openai", "/v1/chat/completions", "api.openai.com")]
    [InlineData("anthropic", "/v1/messages", "api.anthropic.com")]
    [InlineData("gemini", "/v1beta/models/gemini-3.1-flash-lite:generateContent", "generativelanguage.googleapis.com")]
    [InlineData("ollama", "/api/chat", "ollama.fixture")]
    public async Task Adapter_uses_the_documented_contract_with_a_local_http_fixture(string name, string path, string host)
    {
        const string sample = """{"what_happened":"Failed logins increased.","impact":"Evidence limited.","customer_note":"Review recent sign-ins.","recommended_actions":["Review alerts."],"confidence":"low","evidence_refs":[]}""";
        var requests = 0;
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        await using var server = builder.Build();
        server.Run(async http =>
        {
            requests++;
            Assert.Equal(host, http.Request.Host.Host);
            Assert.Equal(path, http.Request.Path.Value);
            Assert.Equal("POST", http.Request.Method);
            Assert.False(http.Request.QueryString.HasValue);
            using var request = await JsonDocument.ParseAsync(http.Request.Body);
            Assert.Contains("Write the prose in Bangla", request.RootElement.GetRawText());
            Assert.Contains("contextVersion", request.RootElement.GetRawText());
            if (name == "openai" || name == "anthropic")
                Assert.Equal("Bearer fixture-only", http.Request.Headers.Authorization.ToString());
            if (name == "anthropic")
                Assert.Equal("2026-10-21", http.Request.Headers["anthropic-version"].ToString());
            if (name == "gemini")
                Assert.Equal("fixture-only", http.Request.Headers["x-goog-api-key"].ToString());
            if (name == "ollama")
                Assert.False(request.RootElement.GetProperty("stream").GetBoolean());
            if (name == "openai" && requests == 1)
            {
                http.Response.StatusCode = 429;
                return;
            }

            object payload = name switch
            {
                "openai" => new { choices = new[] { new { message = new { content = sample } } } },
                "anthropic" => new { content = new[] { new { type = "text", text = sample } } },
                "gemini" => new { candidates = new[] { new { content = new { parts = new[] { new { text = sample } } } } } },
                _ => new { message = new { content = sample } },
            };
            await http.Response.WriteAsJsonAsync(payload);
        });
        await server.StartAsync();
        using var client = server.GetTestClient();
        var provider = new AiHttpProvider(name, AiProviderSettings.Models[name], client, "fixture-only",
            new Uri("http://ollama.fixture"));
        var result = await provider.AnalyzeIncidentAsync("""{"contextVersion":1}""", "bn", default);
        Assert.Equal("low", result.Confidence);
        Assert.Equal(name == "openai" ? 2 : 1, requests);
    }

    [Fact]
    public void Encrypted_credential_is_bound_to_organization_and_provider()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Kella:Ai:KeyEncryptionKey"] = Convert.ToBase64String(new byte[32]),
        }).Build();
        var cipher = new AiKeyCipher(config);
        var org = Guid.NewGuid();
        var value = cipher.Encrypt(org, "anthropic", "fixture-only");
        Assert.DoesNotContain("fixture-only", value);
        Assert.Equal("fixture-only", cipher.Decrypt(org, "anthropic", value));
        Assert.Null(cipher.Decrypt(Guid.NewGuid(), "anthropic", value));
        Assert.Null(cipher.Decrypt(org, "openai", value));
        Assert.NotEqual(value, cipher.Encrypt(org, "anthropic", "fixture-only"));
    }
}
