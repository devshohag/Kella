using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kella.Api.Auth;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Testcontainers.PostgreSql;

namespace Kella.Tests;

public sealed class OwnershipPostgresTests
{
    [Fact]
    public async Task Migration_preserves_mappings_and_enforces_organization_ownership()
    {
        await using var postgres = new PostgreSqlBuilder("postgres:16-alpine").Build();
        await postgres.StartAsync();
        var connection = postgres.GetConnectionString();
        var options = new DbContextOptionsBuilder<KellaDbContext>().UseNpgsql(connection).Options;
        var first = new Organization { Name = "First" };
        var second = new Organization { Name = "Second" };
        var server = new Server { OrganizationId = first.Id, Name = "Existing server" };
        var foreignServer = new Server { OrganizationId = second.Id, Name = "Other server" };
        var tenant = new Tenant { OrganizationId = first.Id, Name = "Existing customer" };
        var foreignTenant = new Tenant { OrganizationId = second.Id, Name = "Other customer" };
        var legacyId = Guid.NewGuid();
        await using (var oldDb = new KellaDbContext(options, new OrgContext()))
        {
            await oldDb.GetService<IMigrator>().MigrateAsync("20261113013038_AddOrganizationDisabledAt");
            oldDb.AddRange(first, second, server, foreignServer, tenant, foreignTenant);
            await oldDb.SaveChangesAsync();
            await oldDb.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO assets ("Id", "OrganizationId", "TenantId", "ServerId", "Kind", "Identifier", "Meta", "CreatedAt", "UpdatedAt")
                VALUES ({legacyId}, {first.Id}, {tenant.Id}, {server.Id}, 2, 'existing.example', jsonb_build_object(), now(), now())
                """);
        }

        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.UseSetting("ConnectionStrings:Postgres", connection);
            builder.UseSetting("Nats:Url", "");
            builder.UseSetting("Kella:DevOrg:Enabled", "false");
            builder.UseSetting("Kella:RunPipelineInApi", "false");
            builder.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
            builder.UseSetting("Kella:Commands:PrivateKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        });
        using var client = factory.CreateClient();
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var tokens = scope.ServiceProvider.GetRequiredService<AuthTokens>();
        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        json.Converters.Add(new JsonStringEnumConverter());
        async Task SignInAsync(Guid organization, UserRole role = UserRole.Owner)
        {
            var user = new User { OrganizationId = organization, Name = "Owner", Email = $"owner-{Guid.NewGuid():N}@test.local", Role = role };
            var session = tokens.CreateSession(user);
            db.AddRange(user, session);
            await db.SaveChangesAsync();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(user, session));
        }

        await SignInAsync(second.Id);
        var foreignResponse = await client.PostAsJsonAsync("/api/workspaces", new WorkspaceInput("Private"));
        foreignResponse.EnsureSuccessStatusCode();
        var foreignWorkspace = (await foreignResponse.Content.ReadFromJsonAsync<Workspace>())!;
        Assert.Empty((await client.GetFromJsonAsync<Asset[]>("/api/assets", json))!);
        Assert.Equal(HttpStatusCode.NotFound, (await client.PutAsJsonAsync($"/api/assets/{legacyId}",
            new AssetInput(foreignServer.Id, "Site", "other.example"))).StatusCode);

        await SignInAsync(first.Id);
        Assert.Empty((await client.GetFromJsonAsync<Workspace[]>("/api/workspaces"))!);
        var legacy = Assert.Single((await client.GetFromJsonAsync<Asset[]>("/api/assets", json))!);
        Assert.Equal(legacyId, legacy.Id);
        Assert.Equal(tenant.Id, legacy.TenantId);
        Assert.Equal(server.Id, legacy.ServerId);
        Assert.Null(legacy.WorkspaceId);
        var workspaceResponse = await client.PostAsJsonAsync("/api/workspaces", new WorkspaceInput("Operations"));
        workspaceResponse.EnsureSuccessStatusCode();
        var workspace = (await workspaceResponse.Content.ReadFromJsonAsync<Workspace>())!;
        var mapping = new AssetInput(server.Id, "Site", "direct.example", WorkspaceId: workspace.Id);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/assets", mapping with { WorkspaceId = foreignWorkspace.Id })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/assets", mapping with { ServerId = foreignServer.Id })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsJsonAsync("/api/assets", mapping with { TenantId = foreignTenant.Id })).StatusCode);
        var created = await client.PostAsJsonAsync("/api/assets", mapping);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var direct = (await created.Content.ReadFromJsonAsync<Asset>(json))!;
        Assert.Null(direct.TenantId);
        Assert.Equal(workspace.Id, direct.WorkspaceId);
        var evt = new KellaEvent { OrganizationId = first.Id, ServerId = server.Id, Module = "web", Type = "web.request", Attrs = new() { ["site"] = "direct.example" } };
        EventAttribution.Apply(evt, [direct]);
        Assert.Equal(direct.Id, evt.AssetId);
        Assert.Null(evt.TenantId);
        Assert.Equal(workspace.Id, evt.WorkspaceId);
        var updated = await client.PutAsJsonAsync($"/api/assets/{direct.Id}", mapping with { TenantId = tenant.Id });
        updated.EnsureSuccessStatusCode();
        Assert.Equal(direct.Id, (await updated.Content.ReadFromJsonAsync<Asset>(json))!.Id);
        var legacyRoute = await client.PostAsJsonAsync($"/api/tenants/{tenant.Id}/assets", new AssetInput(server.Id, "Site", "legacy-route.example"));
        Assert.Equal(HttpStatusCode.Created, legacyRoute.StatusCode);
        Assert.Equal(tenant.Id, (await legacyRoute.Content.ReadFromJsonAsync<Asset>(json))!.TenantId);
        await SignInAsync(first.Id, UserRole.Viewer);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/assets", mapping)).StatusCode);

        db.Assets.Add(new Asset { OrganizationId = first.Id, ServerId = server.Id, WorkspaceId = foreignWorkspace.Id, Kind = AssetKind.Site, Identifier = "invalid.example" });
        var failure = await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
        Assert.Equal(PostgresErrorCodes.ForeignKeyViolation, Assert.IsType<PostgresException>(failure.InnerException).SqlState);
    }
}
