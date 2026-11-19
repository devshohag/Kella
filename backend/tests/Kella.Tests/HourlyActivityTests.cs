using System.Net.Http.Headers;
using System.Net.Http.Json;
using Kella.Api.Auth;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure.Data;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

public sealed class HourlyActivityTests : IDisposable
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

    public void Dispose() => _factory.Dispose();

    [Fact]
    public void Window_starts_at_the_hour_23_hours_before_the_current_hour()
    {
        var now = new DateTimeOffset(2026, 11, 19, 14, 37, 12, TimeSpan.FromHours(6));
        Assert.Equal(new DateTimeOffset(2026, 11, 18, 9, 0, 0, TimeSpan.Zero), HourlyActivity.WindowStart(now));
    }

    [Fact]
    public async Task Guard_and_overview_charts_count_every_event_in_the_window()
    {
        using var client = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "Hourly chart" };
        var server = new Server { OrganizationId = org.Id, Name = "mail-01", Guards = ["mail"] };
        var now = DateTimeOffset.UtcNow;
        KellaEvent Event(string module, string type, DateTimeOffset ts) => new()
        {
            OrganizationId = org.Id, ServerId = server.Id, Module = module, Type = type, Ts = ts,
        };
        db.AddRange(org, server);
        // 250 failed logins in the current hour: more than the 200-event sample the page lists.
        for (var i = 0; i < 250; i++) db.Add(Event("mail", EventTypes.MailAuthFailed, now));
        db.Add(Event("mail", EventTypes.MailAuthSucceeded, now.AddHours(-5)));
        db.Add(Event("mail", EventTypes.MailAuthFailed, now.AddHours(-30))); // outside the window
        db.Add(Event("server", EventTypes.SshAuthFailed, now));
        db.Add(Event("voice", EventTypes.VoiceSipAuthFailed, now));
        await db.SaveChangesAsync();
        var user = new User { OrganizationId = org.Id, Name = "Owner", Email = $"{Guid.NewGuid():N}@test.local", Role = UserRole.Owner };
        db.Users.Add(user);
        var tokens = scope.ServiceProvider.GetRequiredService<AuthTokens>();
        var session = tokens.CreateSession(user);
        db.AuthSessions.Add(session);
        await db.SaveChangesAsync();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(user, session));

        var guard = await client.GetFromJsonAsync<GuardChart>("/api/guards/mail");
        var failed = guard!.Hourly.Series.Single(s => s.Key == "failed").Counts;
        var succeeded = guard.Hourly.Series.Single(s => s.Key == "succeeded").Counts;
        Assert.Equal(24, failed.Length);
        Assert.Equal(250, failed[23]);
        Assert.Equal(250, failed.Sum());
        Assert.Equal(1, succeeded.Sum());

        var overview = await client.GetFromJsonAsync<OverviewDto>("/api/overview");
        var attacks = overview!.Attacks.Series.ToDictionary(s => s.Key, s => s.Counts.Sum());
        Assert.Equal(250, attacks["mail"]);
        Assert.Equal(1, attacks["server"]);
        Assert.Equal(1, attacks["voice"]);
    }

    private sealed record GuardChart(HourlyActivityDto Hourly);
}
