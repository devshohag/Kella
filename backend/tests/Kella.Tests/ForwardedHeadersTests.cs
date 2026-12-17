using System.Net;
using System.Net.Http.Json;
using Kella.Api;
using Kella.Api.Endpoints;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Kella.Tests;

// Lite step L0: behind Caddy the auth rate limit must partition by the forwarded
// client IP, and only when the immediate peer is the trusted proxy network.
public class ForwardedHeadersTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private WebApplicationFactory<Program> Factory(string proxyNetwork) =>
        factory.WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:Postgres", ""); // in-memory database
            b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
            b.UseSetting("Kella:Jwt:SecureCookies", "false");
            b.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
            b.UseSetting("Kella:DevOrg:Enabled", "false");
            b.UseSetting("Kella:RateLimits:AuthPermitLimit", "2");
            b.UseSetting("Kella:ForwardedHeaders:ProxyNetwork", proxyNetwork);
        });

    private static async Task<HttpStatusCode> LoginAttemptAsync(HttpClient client, string forwardedFor)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth/login")
        {
            Content = JsonContent.Create(new LoginRequest("nobody@test.local", "wrong-password", null)),
        };
        request.Headers.Add("X-Kella-Request", "1");
        request.Headers.Add("X-Forwarded-For", forwardedFor);
        request.Headers.Add("X-Forwarded-Proto", "https");
        using var response = await client.SendAsync(request);
        return response.StatusCode;
    }

    [Fact]
    public async Task Two_forwarded_client_ips_get_separate_auth_rate_limits()
    {
        // The test server peer is loopback, standing in for the Caddy container.
        using var trusted = Factory("127.0.0.0/8");
        using var client = trusted.CreateClient();

        Assert.NotEqual(HttpStatusCode.TooManyRequests, await LoginAttemptAsync(client, "203.0.113.10"));
        Assert.NotEqual(HttpStatusCode.TooManyRequests, await LoginAttemptAsync(client, "203.0.113.10"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await LoginAttemptAsync(client, "203.0.113.10"));

        // A different client behind the same proxy still has its own budget.
        Assert.NotEqual(HttpStatusCode.TooManyRequests, await LoginAttemptAsync(client, "203.0.113.11"));
    }

    [Fact]
    public async Task Forwarded_headers_from_an_untrusted_peer_are_ignored()
    {
        // Direct middleware test: TestServer has no peer address, so the trust
        // boundary is exercised with an explicit untrusted remote IP here.
        var options = Options.Create(ForwardedHeadersSetup.CreateOptions("172.30.17.0/24"));
        var middleware = new ForwardedHeadersMiddleware(
            _ => Task.CompletedTask, NullLoggerFactory.Instance, options);
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.99");
        context.Request.Headers["X-Forwarded-For"] = "203.0.113.20";
        context.Request.Headers["X-Forwarded-Proto"] = "https";

        await middleware.Invoke(context);

        Assert.Equal("192.0.2.99", context.Connection.RemoteIpAddress?.ToString());
    }

    [Fact]
    public async Task Forwarded_headers_from_the_proxy_network_replace_the_peer_address()
    {
        var options = Options.Create(ForwardedHeadersSetup.CreateOptions("172.30.17.0/24"));
        var middleware = new ForwardedHeadersMiddleware(
            _ => Task.CompletedTask, NullLoggerFactory.Instance, options);
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("172.30.17.5");
        context.Request.Headers["X-Forwarded-For"] = "203.0.113.20";
        context.Request.Headers["X-Forwarded-Proto"] = "https";

        await middleware.Invoke(context);

        Assert.Equal("203.0.113.20", context.Connection.RemoteIpAddress?.ToString());
        Assert.Equal("https", context.Request.Scheme);
    }
}
