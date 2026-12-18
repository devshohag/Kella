using System.Net;
using System.Net.Http.Json;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Monitoring;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

// Lite step L4: uptime/TCP/heartbeat monitors, status page, Windows enroll block.
public class MonitorTests(WebApplicationFactory<Program> factory)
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

    private HttpClient Client()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Kella-Request", "1");
        return client;
    }

    private async Task<Guid> OrgIdAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        return await db.Organizations.OrderBy(o => o.CreatedAt).Select(o => o.Id).FirstAsync();
    }

    [Fact]
    public async Task Monitor_crud_plan_limit_and_private_target_rejection()
    {
        using var client = Client();
        // Private targets are refused (SSRF guard).
        var priv = await client.PostAsJsonAsync("/api/monitors",
            new MonitorInput("internal", "http", "http://127.0.0.1:8080/", null, 300, null, true, true));
        Assert.Equal(HttpStatusCode.BadRequest, priv.StatusCode);
        // Faster than the Tier 1 interval is refused with an upgrade message.
        var fast = await client.PostAsJsonAsync("/api/monitors",
            new MonitorInput("fast", "http", "https://example.com", null, 60, null, true, true));
        Assert.Equal(HttpStatusCode.BadRequest, fast.StatusCode);

        var created = await client.PostAsJsonAsync("/api/monitors",
            new MonitorInput($"site-{Guid.NewGuid():N}", "http", "https://example.com", null, 300, null, true, true));
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var body = await created.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        var id = body.GetProperty("id").GetGuid();

        var list = await client.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/monitors");
        Assert.Contains(list.EnumerateArray(), m => m.GetProperty("id").GetGuid() == id);
        var plan = await client.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/plan");
        Assert.True(plan.GetProperty("usage").GetProperty("monitors").GetInt32() >= 1);

        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync($"/api/monitors/{id}")).StatusCode);
    }

    [Fact]
    public async Task Three_failures_open_incident_and_success_resolves_it()
    {
        var orgId = await OrgIdAsync();
        Guid monitorId;
        using (var scope = _factory.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var monitor = new UptimeMonitor
            {
                OrganizationId = orgId, Name = $"down-{Guid.NewGuid():N}",
                Kind = MonitorKind.Http, Target = "https://example.com", IntervalSec = 300,
            };
            db.Monitors.Add(monitor);
            await db.SaveChangesAsync();
            monitorId = monitor.Id;
        }
        var service = _factory.Services.GetRequiredService<MonitorService>();
        var now = DateTimeOffset.UtcNow;
        for (var i = 0; i < 3; i++)
        {
            using var scope = _factory.Services.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var monitor = await db.Monitors.FirstAsync(m => m.Id == monitorId);
            await service.ApplyResultAsync(scope, db, monitor,
                new MonitorCheckResult(false, 10, 500, "HTTP 500"), now.AddMinutes(i), default);
        }
        using (var scope = _factory.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var monitor = await db.Monitors.FirstAsync(m => m.Id == monitorId);
            Assert.Equal(MonitorStatus.Down, monitor.Status);
            Assert.NotNull(monitor.IncidentId);
            var incident = await db.Incidents.FirstAsync(i => i.Id == monitor.IncidentId);
            Assert.Equal("uptime.down", incident.Subtype);
            await service.ApplyResultAsync(scope, db, monitor,
                new MonitorCheckResult(true, 10, 200, null), now.AddMinutes(5), default);
        }
        using var verify = _factory.Services.CreateScope();
        verify.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
        var verifyDb = verify.ServiceProvider.GetRequiredService<KellaDbContext>();
        var recovered = await verifyDb.Monitors.FirstAsync(m => m.Id == monitorId);
        Assert.Equal(MonitorStatus.Up, recovered.Status);
        Assert.Null(recovered.IncidentId);
        Assert.Equal(4, await verifyDb.MonitorChecks.CountAsync(c => c.MonitorId == monitorId));
    }

    [Theory]
    [InlineData(true)]   // confirmation re-check succeeds: no incident, streak reset
    [InlineData(false)]  // confirmation re-check fails: incident opens, confirmed
    public async Task Third_failure_is_confirmed_by_immediate_recheck(bool confirmSucceeds)
    {
        var orgId = await OrgIdAsync();
        Guid monitorId;
        using (var scope = _factory.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var monitor = new UptimeMonitor
            {
                OrganizationId = orgId, Name = $"confirm-{Guid.NewGuid():N}",
                Kind = MonitorKind.Http, Target = "https://example.com", IntervalSec = 300,
                ConsecutiveFailures = MonitorService.FailuresBeforeIncident - 1,
            };
            db.Monitors.Add(monitor);
            await db.SaveChangesAsync();
            monitorId = monitor.Id;
        }
        var service = _factory.Services.GetRequiredService<MonitorService>();
        service.DelayAsync = (_, _) => Task.CompletedTask;
        var confirmCalls = 0;
        using (var scope = _factory.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var monitor = await db.Monitors.FirstAsync(m => m.Id == monitorId);
            await service.ApplyResultAsync(scope, db, monitor,
                new MonitorCheckResult(false, 10, 500, "HTTP 500"), DateTimeOffset.UtcNow, default,
                confirmCheck: () =>
                {
                    confirmCalls++;
                    return Task.FromResult(confirmSucceeds
                        ? new MonitorCheckResult(true, 10, 200, null)
                        : new MonitorCheckResult(false, 10, 500, "HTTP 500"));
                });
        }
        Assert.Equal(1, confirmCalls);
        using var verify = _factory.Services.CreateScope();
        verify.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
        var verifyDb = verify.ServiceProvider.GetRequiredService<KellaDbContext>();
        var after = await verifyDb.Monitors.FirstAsync(m => m.Id == monitorId);
        // Both the third failure and the confirmation check are recorded.
        Assert.Equal(2, await verifyDb.MonitorChecks.CountAsync(c => c.MonitorId == monitorId));
        if (confirmSucceeds)
        {
            Assert.Equal(MonitorStatus.Up, after.Status);
            Assert.Equal(0, after.ConsecutiveFailures);
            Assert.Null(after.IncidentId);
        }
        else
        {
            Assert.Equal(MonitorStatus.Down, after.Status);
            Assert.NotNull(after.IncidentId);
            var incident = await verifyDb.Incidents.FirstAsync(i => i.Id == after.IncidentId);
            Assert.Contains("confirmed by an immediate re-check", incident.Summary);
        }
    }


    [Theory]
    [InlineData(true)]   // second location sees it up: no incident
    [InlineData(false)]  // both locations fail: incident opens
    public async Task Down_incident_needs_second_location_to_agree(bool secondaryOk)
    {
        var orgId = await OrgIdAsync();
        Guid monitorId;
        using (var scope = _factory.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var monitor = new UptimeMonitor
            {
                OrganizationId = orgId, Name = $"second-{Guid.NewGuid():N}",
                Kind = MonitorKind.Http, Target = "https://example.com", IntervalSec = 300,
                ConsecutiveFailures = MonitorService.FailuresBeforeIncident - 1,
            };
            db.Monitors.Add(monitor);
            await db.SaveChangesAsync();
            monitorId = monitor.Id;
        }
        var service = _factory.Services.GetRequiredService<MonitorService>();
        service.DelayAsync = (_, _) => Task.CompletedTask;
        service.SecondaryCheckOverride = (_, _) => Task.FromResult<MonitorCheckResult?>(
            secondaryOk ? new(true, 10, 200, null) : new(false, 10, 500, "HTTP 500"));
        try
        {
            using var scope = _factory.Services.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var monitor = await db.Monitors.FirstAsync(m => m.Id == monitorId);
            await service.ApplyResultAsync(scope, db, monitor,
                new MonitorCheckResult(false, 10, 500, "HTTP 500"), DateTimeOffset.UtcNow, default,
                confirmCheck: () => Task.FromResult(new MonitorCheckResult(false, 10, 500, "HTTP 500")));
        }
        finally { service.SecondaryCheckOverride = null; }
        using var verify = _factory.Services.CreateScope();
        verify.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
        var verifyDb = verify.ServiceProvider.GetRequiredService<KellaDbContext>();
        var after = await verifyDb.Monitors.FirstAsync(m => m.Id == monitorId);
        if (secondaryOk)
        {
            Assert.Equal(MonitorStatus.Up, after.Status);
            Assert.Null(after.IncidentId);
        }
        else
        {
            Assert.Equal(MonitorStatus.Down, after.Status);
            var incident = await verifyDb.Incidents.FirstAsync(i => i.Id == after.IncidentId);
            Assert.Contains("second location", incident.Summary);
        }
    }

    [Fact]
    public void Secondary_checker_config_and_signature_are_strict()
    {
        Assert.False(SecondaryChecker.ValidUrl("http://checker.example.com/check"));
        Assert.True(SecondaryChecker.ValidUrl("https://checker.example.com/check"));
        Assert.True(SecondaryChecker.ValidUrl("http://127.0.0.1:8791/check"));
        Assert.False(SecondaryChecker.ValidUrl("https://user:pass@checker.example.com/check"));
        var sig = SecondaryChecker.Sign("0123456789abcdef", "1700000000", "{\"ok\":true}");
        Assert.Equal(64, sig.Length);
        Assert.NotEqual(sig, SecondaryChecker.Sign("0123456789abcdef", "1700000001", "{\"ok\":true}"));
    }


    [Fact]
    public void Import_parser_handles_uptimerobot_json_and_csv()
    {
        var json = """
        {"stat":"ok","monitors":[
          {"friendly_name":"Main","url":"https://example.com","type":1,"interval":300},
          {"friendly_name":"Shop","url":"https://shop.example.com","type":2,"interval":60,
           "keyword_value":"Add to cart","keyword_type":2},
          {"friendly_name":"Pingy","url":"example.com","type":3,"interval":300},
          {"friendly_name":"SSH","url":"example.com","type":4,"port":22,"interval":300},
          {"friendly_name":"Cron","url":"","type":5,"interval":3600}
        ]}
        """;
        var items = MonitorImport.Parse(json);
        Assert.Equal(5, items.Count);
        Assert.Equal("http", items[0].Kind);
        Assert.Equal("Add to cart", items[1].Keyword);
        Assert.False(items[1].KeywordMustContain);
        Assert.False(items[2].Supported);
        Assert.Equal(("tcp", 22), (items[3].Kind, items[3].Port));
        Assert.Equal("heartbeat", items[4].Kind);

        var csv = MonitorImport.Parse("name,url,intervalSec\nBlog,https://blog.example.com,600\n");
        Assert.Single(csv);
        Assert.Equal(600, csv[0].IntervalSec);
        Assert.Throws<FormatException>(() => MonitorImport.Parse("not a monitor list"));
    }

    [Fact]
    public async Task UptimeRobot_fetch_pages_until_exhausted_and_csv_handles_quotes()
    {
        // 120 monitors across 3 pages of 50/50/20 must all arrive.
        var handler = new PagingHandler(total: 120);
        using var http = new HttpClient(handler);
        var payload = await MonitorImport.FetchUptimeRobotAsync("key", http, default);
        Assert.Equal(3, handler.Calls);
        Assert.Equal(120, MonitorImport.Parse(payload).Count);

        var csv = MonitorImport.Parse(
            "name,url,intervalSec\n\"Shop, main\",\"https://shop.example.com/a,b\",120\n" +
            "\"Say \"\"hi\"\"\",https://example.com,300\n");
        Assert.Equal(2, csv.Count);
        Assert.Equal("Shop, main", csv[0].Name);
        Assert.Equal("https://shop.example.com/a,b", csv[0].Target);
        Assert.Equal(120, csv[0].IntervalSec);
        Assert.Equal("Say \"hi\"", csv[1].Name);
    }

    private sealed class PagingHandler(int total) : HttpMessageHandler
    {
        public int Calls;
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken ct)
        {
            Calls++;
            var form = System.Web.HttpUtility.ParseQueryString(
                await request.Content!.ReadAsStringAsync(ct));
            var offset = int.Parse(form["offset"]!);
            var limit = int.Parse(form["limit"]!);
            var items = Enumerable.Range(offset, Math.Max(0, Math.Min(limit, total - offset)))
                .Select(i => $$"""{"friendly_name":"m{{i}}","url":"https://example.com/{{i}}","type":1,"interval":300}""");
            var json = $$"""{"stat":"ok","pagination":{"offset":{{offset}},"limit":{{limit}},"total":{{total}}},"monitors":[{{string.Join(",", items)}}]}""";
            return new HttpResponseMessage(HttpStatusCode.OK)
            { Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json") };
        }
    }

    [Fact]
    public async Task Import_preview_marks_duplicates_and_import_creates_selected()
    {
        using var client = Client();
        var suffix = Guid.NewGuid().ToString("N")[..8];
        var payload = $$"""
        {"monitors":[
          {"friendly_name":"imp-{{suffix}}","url":"https://example.com/{{suffix}}","type":1,"interval":300},
          {"friendly_name":"imp-dup-{{suffix}}","url":"https://example.com/{{suffix}}","type":1,"interval":300}
        ]}
        """;
        var preview = await client.PostAsJsonAsync("/api/monitors/import/preview",
            new ImportPreviewInput(null, payload));
        Assert.Equal(HttpStatusCode.OK, preview.StatusCode);
        var items = (await preview.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>())
            .GetProperty("items");
        Assert.Equal(2, items.GetArrayLength());
        Assert.False(items[0].GetProperty("duplicate").GetBoolean());

        var import = await client.PostAsJsonAsync("/api/monitors/import", new ImportInput([
            new MonitorInput($"imp-{suffix}", "http", $"https://example.com/{suffix}", null, 60, null, true, true),
            new MonitorInput($"imp-dup-{suffix}", "http", $"https://example.com/{suffix}", null, 300, null, true, true),
        ]));
        Assert.Equal(HttpStatusCode.OK, import.StatusCode);
        var result = await import.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        // One created (interval clamped to plan minimum), duplicate skipped.
        Assert.Equal(1, result.GetProperty("created").GetArrayLength());
        Assert.Equal(300, result.GetProperty("created")[0].GetProperty("intervalSec").GetInt32());
        Assert.Equal(1, result.GetProperty("skipped").GetArrayLength());
        var createdId = result.GetProperty("created")[0].GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.NoContent,
            (await client.DeleteAsync($"/api/monitors/{createdId}")).StatusCode);
    }

    [Fact]
    public async Task Heartbeat_ping_and_public_status_page_hide_private_data()
    {
        using var client = Client();
        var created = await client.PostAsJsonAsync("/api/monitors",
            new MonitorInput($"cron-{Guid.NewGuid():N}", "heartbeat", null, null, 3600, 300, true, true));
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var body = await created.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        var pingUrl = body.GetProperty("pingUrl").GetString();
        Assert.NotNull(pingUrl);

        using var anonymous = _factory.CreateClient();
        Assert.Equal(HttpStatusCode.OK, (await anonymous.GetAsync(pingUrl)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound,
            (await anonymous.GetAsync("/api/heartbeat/khb_wrong-token")).StatusCode);

        var slug = $"status-{Guid.NewGuid():N}"[..20];
        var save = await client.PutAsJsonAsync("/api/status-page",
            new StatusPageInput(slug, "My Status", true));
        Assert.Equal(HttpStatusCode.OK, save.StatusCode);
        var page = await anonymous.GetFromJsonAsync<System.Text.Json.JsonElement>($"/api/public/status/{slug}");
        Assert.Equal("My Status", page.GetProperty("title").GetString());
        var text = page.GetRawText();
        Assert.DoesNotContain("example.com", text);
        Assert.DoesNotContain("pingUrl", text);
        // Disabled page disappears.
        await client.PutAsJsonAsync("/api/status-page", new StatusPageInput(slug, "My Status", false));
        Assert.Equal(HttpStatusCode.NotFound, (await anonymous.GetAsync($"/api/public/status/{slug}")).StatusCode);
    }

    [Fact]
    public async Task Windows_enrollment_is_blocked_in_lite_without_consuming_key()
    {
        var orgId = await OrgIdAsync();
        string key;
        using (var scope = _factory.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            key = Kella.Infrastructure.Security.Tokens.Create("ken_");
            db.EnrollmentKeys.Add(new EnrollmentKey
            {
                OrganizationId = orgId,
                KeyHash = Kella.Infrastructure.Security.Tokens.Hash(key),
                ExpiresAt = DateTimeOffset.UtcNow.AddHours(1),
                UsesLeft = 1,
            });
            await db.SaveChangesAsync();
        }
        using var anonymous = _factory.CreateClient();
        var response = await anonymous.PostAsJsonAsync("/api/agent/enroll",
            new EnrollRequest(key, "win-host", "Windows Server 2025", 4, 8192, null, "1.0"));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        using var verify = _factory.Services.CreateScope();
        verify.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
        var verifyDb = verify.ServiceProvider.GetRequiredService<KellaDbContext>();
        var stored = await verifyDb.EnrollmentKeys
            .FirstAsync(k => k.KeyHash == Kella.Infrastructure.Security.Tokens.Hash(key));
        Assert.Equal(1, stored.UsesLeft);
    }

    [Fact]
    public async Task Monitor_list_includes_30_day_buckets_and_uptime()
    {
        var orgId = await OrgIdAsync();
        var monitorId = Guid.NewGuid();
        using (var scope = _factory.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(orgId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            db.Monitors.Add(new UptimeMonitor
            {
                Id = monitorId, OrganizationId = orgId, Name = $"bucket-{monitorId:N}",
                Kind = MonitorKind.Http, Target = "https://example.com", IntervalSec = 300,
            });
            var today = DateTimeOffset.UtcNow;
            db.MonitorChecks.AddRange(
                new MonitorCheck { OrganizationId = orgId, MonitorId = monitorId, Ts = today, Ok = true, LatencyMs = 180 },
                new MonitorCheck { OrganizationId = orgId, MonitorId = monitorId, Ts = today.AddMinutes(-5), Ok = false, LatencyMs = 2400 },
                new MonitorCheck { OrganizationId = orgId, MonitorId = monitorId, Ts = today.AddDays(-2), Ok = true });
            await db.SaveChangesAsync();
        }
        using var client = Client();
        var list = await client.GetFromJsonAsync<System.Text.Json.JsonElement>("/api/monitors");
        var mine = list.EnumerateArray().First(m => m.GetProperty("id").GetGuid() == monitorId);
        Assert.Equal(66.67, mine.GetProperty("uptimePct30d").GetDouble());
        var days = mine.GetProperty("days");
        Assert.Equal(30, days.GetArrayLength());
        var last = days[29];
        Assert.Equal(2, last.GetProperty("checks").GetInt32());
        Assert.Equal(1, last.GetProperty("failures").GetInt32());
        Assert.Equal(50, last.GetProperty("uptimePct").GetDouble());
        // A day with no retained checks reports no data, not fake 100%.
        Assert.Equal(0, days[0].GetProperty("checks").GetInt32());
        Assert.Equal(System.Text.Json.JsonValueKind.Null, days[0].GetProperty("uptimePct").ValueKind);
        // Sparkline points: last 24h latencies, oldest first; the 2-day-old
        // check (no latency) is excluded.
        var recent = mine.GetProperty("recentLatencies");
        Assert.Equal(2, recent.GetArrayLength());
        Assert.Equal(2400, recent[0].GetProperty("latencyMs").GetInt32());
        Assert.False(recent[0].GetProperty("ok").GetBoolean());
        Assert.Equal(180, recent[1].GetProperty("latencyMs").GetInt32());
    }
}
