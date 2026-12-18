using System.Net;
using Kella.Core.Domain;
using Kella.Core.Rules;
using Kella.Infrastructure;
using Kella.Infrastructure.Alerting;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Monitoring;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

namespace Kella.Tests;

// Phase E: failed services, container down, keyword/response-time monitors,
// maintenance pause and alert reminders.
public class PhaseETests(WebApplicationFactory<Program> factory)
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
    });

    private static KellaEvent Event(string type, Dictionary<string, string> attrs) => new()
    {
        OrganizationId = Guid.NewGuid(), ServerId = Guid.NewGuid(), Ts = DateTimeOffset.UtcNow,
        Module = type.Split('.')[0], Type = type, Severity = Severity.Critical, Attrs = attrs,
    };

    [Fact]
    public void Service_failed_and_container_down_rules_open_and_recover()
    {
        var service = new ServiceFailedRule();
        var down = service.Evaluate(Event("server.service_failed", new() { ["service"] = "nginx.service" }));
        Assert.NotNull(down);
        Assert.Equal("service.failed", down!.RuleCode);
        Assert.False(down.IsRecovery);
        var up = service.Evaluate(Event("server.service_recovered", new() { ["service"] = "nginx.service" }));
        Assert.True(up!.IsRecovery);
        Assert.Equal(down.IncidentKey, up.IncidentKey);
        Assert.Null(service.Evaluate(Event("server.service_failed", new() { ["service"] = "../evil" })));

        var container = new ContainerDownRule();
        var cDown = container.Evaluate(Event("container.down",
            new() { ["container"] = "shop-api", ["state"] = "exited", ["restarts"] = "4" }));
        Assert.Equal("container.down", cDown!.RuleCode);
        var cUp = container.Evaluate(Event("container.up",
            new() { ["container"] = "shop-api", ["state"] = "running", ["restarts"] = "4" }));
        Assert.True(cUp!.IsRecovery);
        Assert.Equal(cDown.IncidentKey, cUp.IncidentKey);
    }

    private sealed class FakeHandler(string body, int delayMs = 0) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken ct)
        {
            if (delayMs > 0) await Task.Delay(delayMs, ct);
            return new HttpResponseMessage(HttpStatusCode.OK)
            { Content = new StringContent(body) };
        }
    }

    [Fact]
    public async Task Keyword_and_response_time_checks()
    {
        var scopes = _factory.Services.GetRequiredService<IServiceScopeFactory>();
        var ok = new MonitorService(scopes, NullLogger<MonitorService>.Instance,
            new HttpClient(new FakeHandler("<html>All systems go</html>")));
        var found = await ok.CheckHttpAsync("https://93.184.216.34/", default, "systems go", true, null);
        Assert.True(found.Ok);
        var missing = await ok.CheckHttpAsync("https://93.184.216.34/", default, "checkout open", true, null);
        Assert.False(missing.Ok);
        Assert.Contains("Keyword not found", missing.Error);
        var forbidden = await ok.CheckHttpAsync("https://93.184.216.34/", default, "systems go", false, null);
        Assert.False(forbidden.Ok);

        var slow = new MonitorService(scopes, NullLogger<MonitorService>.Instance,
            new HttpClient(new FakeHandler("ok", delayMs: 300)));
        var slowResult = await slow.CheckHttpAsync("https://93.184.216.34/", default, null, true, 100);
        Assert.False(slowResult.Ok);
        Assert.Contains("Slow response", slowResult.Error);
    }

    [Fact]
    public async Task Paused_monitor_opens_no_incident_and_reminder_caps()
    {
        Guid orgId, monitorId, incidentId;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            orgId = await db.Organizations.OrderBy(o => o.CreatedAt).Select(o => o.Id).FirstAsync();
        }
        using (var scope = _factory.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var monitor = new UptimeMonitor
            {
                OrganizationId = orgId, Name = $"paused-{Guid.NewGuid():N}", Kind = MonitorKind.Http,
                Target = "https://93.184.216.34/", IntervalSec = 60,
                PausedUntil = DateTimeOffset.UtcNow.AddHours(2),
            };
            db.Monitors.Add(monitor);
            var incident = new Incident
            {
                OrganizationId = orgId, Type = "server", Subtype = "service.failed",
                Severity = Severity.Critical, Title = "Service failed: nginx.service",
                OpenedAt = DateTimeOffset.UtcNow.AddHours(-2),
            };
            db.Incidents.Add(incident);
            await db.SaveChangesAsync();
            monitorId = monitor.Id;
            incidentId = incident.Id;
        }
        var service = _factory.Services.GetRequiredService<MonitorService>();
        await service.CheckOrganizationAsync(orgId, DateTimeOffset.UtcNow);
        using (var scope = _factory.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var monitor = await db.Monitors.FirstAsync(m => m.Id == monitorId);
            Assert.Equal(MonitorStatus.Unknown, monitor.Status);
            Assert.Null(monitor.IncidentId);
        }
        var worker = new AlertDeliveryWorker(
            _factory.Services.GetRequiredService<IServiceScopeFactory>(),
            NullLogger<AlertDeliveryWorker>.Instance);
        await worker.ProcessAsync(default);
        using var verify = _factory.Services.CreateScope();
        verify.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
        var verifyDb = verify.ServiceProvider.GetRequiredService<KellaDbContext>();
        var reminded = await verifyDb.Incidents.FirstAsync(i => i.Id == incidentId);
        Assert.Equal(1, reminded.ReminderCount);
        Assert.NotNull(reminded.LastReminderAt);
        // Immediate second sweep must not remind again (interval not reached).
        await worker.ProcessAsync(default);
        verifyDb.ChangeTracker.Clear();
        var again = await verifyDb.Incidents.FirstAsync(i => i.Id == incidentId);
        Assert.Equal(1, again.ReminderCount);
    }
}
