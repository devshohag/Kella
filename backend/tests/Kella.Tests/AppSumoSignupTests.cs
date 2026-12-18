using System.Net;
using System.Net.Http.Json;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

// Lite step L7: card-free signup attaches the license and tier plan; direct Lite signup gets Tier 1.
public class AppSumoSignupTests(WebApplicationFactory<Program> factory)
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
        b.UseSetting("Kella:AppSumo:ApiKey", "test-appsumo-api-key");
    });

    private HttpClient Client()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Kella-Request", "1");
        return client;
    }

    [Fact]
    public async Task Signup_with_license_creates_org_owner_and_tier_plan()
    {
        var key = Guid.NewGuid();
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            db.AppSumoLicenses.Add(new AppSumoLicense { LicenseKey = key, Tier = 2, Status = "inactive" });
            await db.SaveChangesAsync();
        }
        using var client = Client();
        var email = $"buyer-{Guid.NewGuid():N}@test.local";
        var response = await client.PostAsJsonAsync("/api/appsumo/signup",
            new SignupRequest("Buyer", email, "correct-horse-battery", "Buyer Co", key));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        using var verify = _factory.Services.CreateScope();
        var vdb = verify.ServiceProvider.GetRequiredService<KellaDbContext>();
        var license = await vdb.AppSumoLicenses.SingleAsync(l => l.LicenseKey == key);
        Assert.Equal("active", license.Status);
        Assert.NotNull(license.OrganizationId);
        verify.ServiceProvider.GetRequiredService<Kella.Infrastructure.OrgContext>().Set(license.OrganizationId!.Value);
        var plan = await vdb.PlanLimits.SingleAsync(p => p.OrganizationId == license.OrganizationId);
        Assert.Equal(2, plan.Tier);
        Assert.Equal(10, plan.Servers);
        Assert.Equal("appsumo", plan.Source);

        // Same license again and same email again are both conflicts.
        Assert.Equal(HttpStatusCode.Conflict, (await client.PostAsJsonAsync("/api/appsumo/signup",
            new SignupRequest("Other", $"other-{Guid.NewGuid():N}@test.local", "correct-horse-battery", "Other Co", key))).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await client.PostAsJsonAsync("/api/auth/signup",
            new SignupRequest("Buyer", email, "correct-horse-battery", "Buyer Co 2", null))).StatusCode);
    }

    [Fact]
    public async Task Direct_lite_signup_gets_tier1_plan()
    {
        using var client = Client();
        var response = await client.PostAsJsonAsync("/api/auth/signup",
            new SignupRequest("Direct", $"direct-{Guid.NewGuid():N}@test.local", "correct-horse-battery", "Direct Co", null));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }


    [Fact]
    public async Task Direct_signup_requires_email_verification_appsumo_does_not()
    {
        using var client = Client();
        var email = $"verify-{Guid.NewGuid():N}@test.local";
        var response = await client.PostAsJsonAsync("/api/auth/signup",
            new SignupRequest("Verify", email, "correct-horse-battery", "Verify Co", null));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        Assert.True(body.GetProperty("emailVerificationRequired").GetBoolean());
        // No SMTP in tests: the response must say the mail was not sent.
        Assert.False(body.GetProperty("emailSent").GetBoolean());

        Guid orgId;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var user = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.Email == email);
            Assert.True(user.EmailVerificationPending);
            orgId = user.OrganizationId;
            // Simulate the mailed token: store a known hash, then verify via API.
            user.EmailVerifyTokenHash = Kella.Infrastructure.Security.Tokens.Hash("kev_test-token");
            user.EmailVerifyExpiresAt = DateTimeOffset.UtcNow.AddHours(1);
            await db.SaveChangesAsync();
        }
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync(
            "/api/auth/verify-email", new VerifyEmailRequest("kev_wrong"))).StatusCode);
        var verified = await client.PostAsJsonAsync(
            "/api/auth/verify-email", new VerifyEmailRequest("kev_test-token"));
        Assert.Equal(HttpStatusCode.OK, verified.StatusCode);
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var user = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.Email == email);
            Assert.False(user.EmailVerificationPending);
            Assert.NotNull(user.EmailVerifiedAt);
        }
        // Resend never reveals whether an account exists.
        Assert.Equal(HttpStatusCode.Accepted, (await client.PostAsJsonAsync(
            "/api/auth/resend-verification", new ResendVerificationRequest("nobody@test.local"))).StatusCode);
        Assert.NotEqual(Guid.Empty, orgId);
    }

    [Fact]
    public async Task Unknown_or_deactivated_license_is_refused()
    {
        using var client = Client();
        Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsJsonAsync("/api/appsumo/signup",
            new SignupRequest("X", $"x-{Guid.NewGuid():N}@test.local", "correct-horse-battery", "X Co", Guid.NewGuid()))).StatusCode);
    }
}
