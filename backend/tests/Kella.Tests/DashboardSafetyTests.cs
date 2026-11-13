using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Kella.Api.Auth;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

public sealed class DashboardSafetyTests : IDisposable
{
    private readonly WebApplicationFactory<Program> _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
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

    private static async Task SignInAsync(HttpClient client, IServiceProvider services, User user)
    {
        var db = services.GetRequiredService<KellaDbContext>();
        if (db.Entry(user).State == EntityState.Detached)
            db.Users.Add(user);
        var tokens = services.GetRequiredService<AuthTokens>();
        var session = tokens.CreateSession(user);
        db.AuthSessions.Add(session);
        await db.SaveChangesAsync();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(user, session));
    }

    [Theory]
    [InlineData(UserRole.Viewer, "approve", HttpStatusCode.Forbidden)]
    [InlineData(UserRole.Viewer, "release", HttpStatusCode.Forbidden)]
    [InlineData(UserRole.Responder, "approve", HttpStatusCode.NoContent)]
    [InlineData(UserRole.Admin, "approve", HttpStatusCode.NoContent)]
    [InlineData(UserRole.Owner, "approve", HttpStatusCode.NoContent)]
    public async Task Action_mutation_requires_responder(UserRole role, string operation, HttpStatusCode expected)
    {
        var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "Permission test" };
        var user = new User { OrganizationId = org.Id, Name = "User", Email = $"{Guid.NewGuid()}@test.local", Role = role };
        var action = new KellaAction { OrganizationId = org.Id, ServerId = Guid.NewGuid(), Kind = "hold_sender", Mode = ActionMode.Approval, Status = ActionStatus.PendingApproval, ExpiresAt = DateTimeOffset.UtcNow.AddHours(1) };
        db.AddRange(org, user, action);
        await db.SaveChangesAsync();
        await SignInAsync(client, scope.ServiceProvider, user);
        var result = await client.PostAsync($"/api/actions/{action.Id}/{operation}", null);
        Assert.Equal(expected, result.StatusCode);
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org.Id);
        db.ChangeTracker.Clear();
        var saved = await db.Actions.SingleAsync(a => a.Id == action.Id);
        Assert.Equal(expected == HttpStatusCode.Forbidden ? ActionStatus.PendingApproval : ActionStatus.Queued, saved.Status);
        Assert.Equal(expected == HttpStatusCode.Forbidden ? 0 : 1, await db.AgentCommands.CountAsync(c => c.ActionId == action.Id));
    }

    [Fact]
    public async Task Tenant_assets_cannot_reference_another_organizations_server()
    {
        var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "Tenant test" };
        var tenant = new Tenant { OrganizationId = org.Id, Name = "Customer" };
        var otherOrg = new Organization { Name = "Other org" };
        var other = new Server { OrganizationId = otherOrg.Id, Name = "Other server" };
        var user = new User { OrganizationId = org.Id, Name = "Admin", Email = $"{Guid.NewGuid()}@test.local", Role = UserRole.Admin };
        db.AddRange(org, otherOrg, tenant, other, user);
        await db.SaveChangesAsync();
        await SignInAsync(client, scope.ServiceProvider, user);
        var response = await client.PostAsJsonAsync($"/api/tenants/{tenant.Id}/assets", new AssetInput(other.Id, "Mailbox", "bill@example.com"));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        await SignInAsync(client, scope.ServiceProvider, new User { OrganizationId = other.OrganizationId, Name = "Other", Email = "other@test.local", Role = UserRole.Admin });
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/api/tenants/{tenant.Id}")).StatusCode);
    }

    [Theory]
    [InlineData("/api/tenants")]
    [InlineData("/api/settings/alerts")]
    public async Task Viewer_cannot_change_management_settings(string path)
    {
        var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var orgId = await db.Organizations.Select(o => o.Id).FirstAsync();
        var user = new User { OrganizationId = orgId, Name = "Viewer", Email = "viewer@test.local", Role = UserRole.Viewer };
        await SignInAsync(client, scope.ServiceProvider, user);
        var result = path.EndsWith("alerts", StringComparison.Ordinal)
            ? await client.PutAsJsonAsync(path, new AlertSettingsInput([]))
            : await client.PostAsJsonAsync(path, new TenantInput("New customer", null, null, null, null));
        Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
    }

    [Fact]
    public async Task New_dashboard_reads_are_org_scoped_and_enrollment_watches_the_matching_key()
    {
        var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var orgId = await db.Organizations.Select(o => o.Id).FirstAsync();
        var user = new User { OrganizationId = orgId, Name = "Admin", Email = "admin@test.local", Role = UserRole.Admin };
        await SignInAsync(client, scope.ServiceProvider, user);
        var otherId = Guid.NewGuid();
        var hidden = new Tenant { OrganizationId = otherId, Name = "Other customer" };
        var otherKey = new EnrollmentKey { OrganizationId = otherId, KeyHash = "other-key" };
        var ownKey = new EnrollmentKey { OrganizationId = orgId, KeyHash = "own-key", UsesLeft = 1, ExpiresAt = DateTimeOffset.UtcNow.AddHours(1) };
        db.AddRange(hidden, otherKey, ownKey);
        foreach (var module in new[] { "mail", "web", "voice" })
            db.Events.Add(new KellaEvent { OrganizationId = otherId, ServerId = Guid.NewGuid(), Module = module, Type = "other-secret", Ts = DateTimeOffset.UtcNow });
        await db.SaveChangesAsync();
        foreach (var module in new[] { "mail", "web", "voice" })
            Assert.DoesNotContain("other-secret", await client.GetStringAsync($"/api/guards/{module}"));
        Assert.DoesNotContain("Other customer", await client.GetStringAsync("/api/tenants"));
        Assert.Equal(HttpStatusCode.NotFound, (await client.PutAsJsonAsync($"/api/tenants/{hidden.Id}", new TenantInput("Changed", null, null, null, null))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsJsonAsync($"/api/tenants/{hidden.Id}/assets", new AssetInput(Guid.NewGuid(), "Mailbox", "x@test.local"))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/api/servers/enrollment-keys/{otherKey.Id}/server")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.GetAsync($"/api/servers/enrollment-keys/{ownKey.Id}/server")).StatusCode);
        // An unrelated enrollment cannot complete this install command's detection flow.
        var server = new Server { OrganizationId = orgId, Name = "Matching server" };
        db.Servers.Add(server);
        db.AuditLog.Add(new AuditEntry { OrganizationId = orgId, ActorType = "agent", ActorId = server.Id.ToString(), Verb = "server.enrolled", Target = $"server:{server.Id}", DataJson = System.Text.Json.JsonSerializer.Serialize(new { enrollmentKeyId = ownKey.Id }) });
        await db.SaveChangesAsync();
        var found = await client.GetFromJsonAsync<ServerListItem>($"/api/servers/enrollment-keys/{ownKey.Id}/server");
        Assert.Equal(server.Id, found!.Id);
    }

    [Theory]
    [InlineData("mail", "user", "BILL@Example.COM", AssetKind.Mailbox, "bill@example.com")]
    [InlineData("mail", "sender", "bill@example.com", AssetKind.Domain, "example.com")]
    [InlineData("web", "site", "Shop.Example.com.", AssetKind.Site, "shop.example.com")]
    [InlineData("voice", "trunk", "main", AssetKind.SipTrunk, "main")]
    public void Attribution_uses_only_matching_org_and_server(string module, string attribute, string value, AssetKind kind, string identifier)
    {
        var evt = new KellaEvent { OrganizationId = Guid.NewGuid(), ServerId = Guid.NewGuid(), Module = module, Type = "test", Attrs = new() { [attribute] = value } };
        var asset = new Asset { OrganizationId = evt.OrganizationId, ServerId = evt.ServerId, TenantId = Guid.NewGuid(), Kind = kind, Identifier = identifier };
        EventAttribution.Apply(evt, [asset]);
        Assert.Equal(asset.TenantId, evt.TenantId);
        Assert.Equal(asset.Id, evt.AssetId);
        evt.TenantId = evt.AssetId = null;
        asset.ServerId = Guid.NewGuid();
        EventAttribution.Apply(evt, [asset]);
        Assert.Null(evt.TenantId);
        asset.ServerId = evt.ServerId;
        asset.OrganizationId = Guid.NewGuid();
        EventAttribution.Apply(evt, [asset]);
        Assert.Null(evt.TenantId);
    }

    public void Dispose() => _factory.Dispose();
}
