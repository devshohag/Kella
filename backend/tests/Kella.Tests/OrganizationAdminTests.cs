using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Kella.Api.Administration;
using Kella.Api.Auth;
using Kella.Api.Endpoints;
using Kella.Core.Auth;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Security;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

public sealed class OrganizationAdminTests
{
    [Fact]
    public async Task Provisioned_owners_are_isolated_and_disable_blocks_existing_credentials()
    {
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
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
        using var alpha = factory.CreateClient();
        using var beta = factory.CreateClient();
        using var agent = factory.CreateClient();
        alpha.DefaultRequestHeaders.Add("X-Kella-Request", "1");
        beta.DefaultRequestHeaders.Add("X-Kella-Request", "1");
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = scope.ServiceProvider.GetRequiredService<OrgContext>();
        const string password = "test-only-owner-password";

        async Task<string> RunAsync(params string[] args)
        {
            using var output = new StringWriter();
            using var error = new StringWriter();
            var result = await OrganizationAdminCommand.ExecuteAsync(db, args, "test-operator", password, output, error, default);
            Assert.True(result == 0, error.ToString());
            return output.ToString().Trim();
        }

        async Task SignInAsync(HttpClient client, string email)
        {
            var login = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest(email, password, null));
            login.EnsureSuccessStatusCode();
            var challenge = await login.Content.ReadFromJsonAsync<LoginResponse>();
            Assert.True(challenge!.TotpSetupRequired);
            var setup = await client.PostAsJsonAsync("/api/auth/totp/setup", new TotpSetupRequest(challenge.SetupToken!));
            setup.EnsureSuccessStatusCode();
            var secret = (await setup.Content.ReadFromJsonAsync<TotpSetupResponse>())!.Secret;
            var enable = await client.PostAsJsonAsync("/api/auth/totp/enable",
                new TotpEnableRequest(challenge.SetupToken!, Totp.Code(secret, DateTimeOffset.UtcNow)));
            enable.EnsureSuccessStatusCode();
        }

        var alphaId = Guid.Parse(await RunAsync("create", "Alpha", "ALPHA@test.local", "Alpha Owner"));
        var betaId = Guid.Parse(await RunAsync("create", "Beta", "beta@test.local", "Beta Owner", "bn"));
        await RunAsync("configure", betaId.ToString(), "Beta Updated", "en");
        Assert.Contains("Beta Updated", await RunAsync("list"));
        await SignInAsync(alpha, "alpha@test.local");
        await SignInAsync(beta, "beta@test.local");
        var customer = await alpha.PostAsJsonAsync("/api/tenants", new TenantInput("Alpha customer", null, null, null, null));
        Assert.Equal(HttpStatusCode.Created, customer.StatusCode);
        var tenant = await customer.Content.ReadFromJsonAsync<Tenant>();
        Assert.Equal(HttpStatusCode.NotFound, (await beta.GetAsync($"/api/tenants/{tenant!.Id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await beta.PutAsJsonAsync($"/api/tenants/{tenant.Id}", new TenantInput("Change", null, null, null, null))).StatusCode);
        Assert.DoesNotContain("Alpha customer", await beta.GetStringAsync("/api/tenants"));

        var server = new Server { OrganizationId = alphaId, Name = "Alpha server", KeyHash = Tokens.Hash("test-agent-token") };
        db.Servers.Add(server);
        await db.SaveChangesAsync();
        agent.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "test-agent-token");
        Assert.Equal(HttpStatusCode.OK, (await agent.GetAsync("/api/agent/commands?wait=0")).StatusCode);

        await RunAsync("disable", alphaId.ToString());
        await RunAsync("disable", alphaId.ToString());
        Assert.Equal(HttpStatusCode.Unauthorized, (await alpha.GetAsync("/api/tenants")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await alpha.PostAsync("/api/auth/refresh", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await alpha.PostAsJsonAsync("/api/auth/login", new LoginRequest("alpha@test.local", password, null))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await agent.GetAsync("/api/agent/commands?wait=0")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await beta.GetAsync("/api/tenants")).StatusCode);
        org.Set(alphaId);
        Assert.Single(await db.AuditLog.Where(a => a.Verb == "organization.disabled" && a.ActorId == "test-operator").ToListAsync());
        Assert.Single(await db.AuditLog.Where(a => a.Verb == "organization.created" && a.ActorId == "test-operator").ToListAsync());
        using var betaScope = factory.Services.CreateScope();
        betaScope.ServiceProvider.GetRequiredService<OrgContext>().Set(betaId);
        var betaDb = betaScope.ServiceProvider.GetRequiredService<KellaDbContext>();
        Assert.Single(await betaDb.AuditLog.Where(a => a.Verb == "organization.configured" && a.ActorId == "test-operator").ToListAsync());
    }
}
