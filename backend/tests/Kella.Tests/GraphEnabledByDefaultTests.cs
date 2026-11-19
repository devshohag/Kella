using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Graph;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

public sealed class GraphEnabledByDefaultTests
{
    private static WebApplicationFactory<Program> Factory(bool enabledByDefault) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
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
            b.UseSetting("Kella:Graph:EnabledByDefault", enabledByDefault ? "true" : "false");
        });

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Maintenance_turns_on_the_risk_map_only_where_no_choice_was_made(bool enabledByDefault)
    {
        using var factory = Factory(enabledByDefault);
        using var optionsScope = factory.Services.CreateScope();
        var options = optionsScope.ServiceProvider.GetRequiredService<DbContextOptions<KellaDbContext>>();
        var fresh = new Organization { Name = "Never chose" };
        var optedOut = new Organization { Name = "Turned it off" };
        optedOut.Settings[GraphOptions.EnabledSetting] = "false";
        await using (var db = new KellaDbContext(options, new OrgContext()))
        {
            db.AddRange(fresh, optedOut);
            await db.SaveChangesAsync();
        }

        await factory.Services.GetRequiredService<GraphMaintenanceService>().RunOnceAsync(CancellationToken.None);

        await using var check = new KellaDbContext(options, new OrgContext());
        var settings = await check.Organizations.IgnoreQueryFilters().AsNoTracking()
            .Where(o => o.Id == fresh.Id || o.Id == optedOut.Id).ToDictionaryAsync(o => o.Id, o => o.Settings);
        Assert.Equal(enabledByDefault, GraphOptions.Enabled(settings[fresh.Id]));
        Assert.False(GraphOptions.Enabled(settings[optedOut.Id]));
        var audited = await check.AuditLog.IgnoreQueryFilters()
            .AnyAsync(a => a.OrganizationId == fresh.Id && a.Verb == "graph.enabled");
        Assert.Equal(enabledByDefault, audited);
        Assert.Equal(enabledByDefault, await check.GraphStates.IgnoreQueryFilters()
            .AnyAsync(s => s.OrganizationId == fresh.Id && s.BackfilledAt != null));
    }
}
