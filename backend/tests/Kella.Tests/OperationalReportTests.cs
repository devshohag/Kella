using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Kella.Api.Auth;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Reports;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

public sealed class OperationalReportTests
{
    [Fact]
    public async Task Reports_and_exports_recheck_tenant_scope_and_carry_factual_references()
    {
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:Postgres", "");
            b.UseSetting("Nats:Url", "");
            b.UseSetting("Kella:RunPipelineInApi", "false");
            b.UseSetting("Kella:DevOrg:Enabled", "false");
        });
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var tokens = scope.ServiceProvider.GetRequiredService<AuthTokens>();
        var org = new Organization { Name = "Report fixture" };
        var a = new Tenant { OrganizationId = org.Id, Name = "A" };
        var b = new Tenant { OrganizationId = org.Id, Name = "B" };
        var server = new Server { OrganizationId = org.Id, Name = "Fixture" };
        var first = new User { OrganizationId = org.Id, Role = UserRole.Viewer, Name = "First",
            Email = "first@report.test", TenantAccessId = a.Id };
        var second = new User { OrganizationId = org.Id, Role = UserRole.Viewer, Name = "Second",
            Email = "second@report.test", TenantAccessId = b.Id };
        var firstSession = tokens.CreateSession(first);
        var secondSession = tokens.CreateSession(second);
        var now = DateTimeOffset.UtcNow;
        var visible = new Incident { OrganizationId = org.Id, TenantId = a.Id, ServerId = server.Id, Type = "<script>alert(1)</script>",
            Title = "Visible", Number = 1, OpenedAt = now.AddHours(-1), AcknowledgedAt = now.AddMinutes(-59) };
        var hidden = new Incident { OrganizationId = org.Id, TenantId = b.Id, ServerId = server.Id, Type = "mail",
            Title = "Hidden", Number = 900002, OpenedAt = now.AddHours(-1) };
        db.AddRange(org, a, b, server, first, second, firstSession, secondSession, visible, hidden,
            new KellaEvent { OrganizationId = org.Id, TenantId = a.Id, ServerId = server.Id, Type = EventTypes.DatabaseHealth, Module = "database", Ts = now.AddMinutes(-2) });
        await db.SaveChangesAsync();
        using var reader = Client(first, firstSession);
        using var another = Client(second, secondSession);
        var range = new ReportRange(now.AddDays(-1), now, "organization", null);
        var url = $"/api/reports?from={Uri.EscapeDataString(range.From.ToString("O"))}&to={Uri.EscapeDataString(range.To.ToString("O"))}";
        var report = (await reader.GetFromJsonAsync<OperationalReport>(url))!;
        Assert.Equal(visible.Id, Assert.Single(report.Incidents).Id);
        Assert.Equal(60, report.Incidents[0].AcknowledgementSeconds);
        Assert.Equal(EventTypes.DatabaseHealth, Assert.Single(report.Health).EventType);
        Assert.Equal(HttpStatusCode.NotFound, (await reader.GetAsync(url + $"&kind=customer&targetId={b.Id}")).StatusCode);
        Assert.Empty(report.AiAnalyses);

        foreach (var format in new[] { "html", "csv", "pdf" })
        {
            using var issued = await reader.PostAsJsonAsync("/api/reports/export-link", new { range, format });
            issued.EnsureSuccessStatusCode();
            var link = (await issued.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("url").GetString()!;
            Assert.Equal(HttpStatusCode.NotFound, (await another.GetAsync(link)).StatusCode);
            using var download = await reader.GetAsync(link);
            download.EnsureSuccessStatusCode();
            var bytes = await download.Content.ReadAsByteArrayAsync();
            var rendered = Encoding.UTF8.GetString(bytes);
            Assert.Contains("INC-1", rendered);
            Assert.DoesNotContain("INC-900002", rendered);
            if (format == "html")
            {
                Assert.Contains("&lt;script&gt;", rendered);
                Assert.DoesNotContain("<script>", rendered);
            }
            if (format == "pdf") Assert.StartsWith("%PDF-1.4", rendered);
        }

        HttpClient Client(User user, AuthSession session)
        {
            var client = factory.CreateClient();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(user, session));
            return client;
        }
    }
}
