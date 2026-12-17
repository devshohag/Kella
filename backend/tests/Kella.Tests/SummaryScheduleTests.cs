using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Ai;
using Kella.Infrastructure.Alerting;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Reports;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

namespace Kella.Tests;

public sealed class SummaryScheduleTests
{
    [Theory]
    [InlineData(3, 9, 13, 23)]
    [InlineData(11, 2, 14, 25)]
    public void Reporting_period_uses_local_midnights_across_daylight_saving(int month, int day, int utcHour, int priorHours)
    {
        var zone = TimeZoneInfo.FindSystemTimeZoneById(OperatingSystem.IsWindows() ? "Eastern Standard Time" : "America/New_York");
        var schedule = new SummarySchedule(true, true, new TimeOnly(9, 0), [], false);
        var time = new DateTimeOffset(2026, month, day, utcHour, 0, 0, TimeSpan.Zero);
        Assert.Empty(schedule.Due(time.AddMinutes(-1), zone));
        var periods = schedule.Due(time, zone).ToArray();
        Assert.Equal(2, periods.Length);
        Assert.Equal(priorHours, (periods[0].To - periods[0].From).TotalHours);
        Assert.Equal(periods[0].Key, schedule.Due(time.AddHours(1), zone).First().Key);
        Assert.Equal(periods[1].Key, schedule.Due(time.AddDays(2), zone).Last().Key);
    }

    [Fact]
    public async Task Summary_sends_facts_over_smtp_even_without_ai_and_dedupes_the_period()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = deadline.Token;
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Kella:Smtp:Host"] = "127.0.0.1", ["Kella:Smtp:Port"] = port.ToString(),
            ["Kella:Smtp:From"] = "kella@fixture.test", ["Kella:Smtp:StartTls"] = "false",
        }).Build();
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(config).AddLogging().AddKellaInfrastructure(config);
        services.AddScoped<OperationalReports>();
        await using var root = services.BuildServiceProvider();
        var org = new Organization { Name = "SMTP summary fixture" };
        var recipient = new User { OrganizationId = org.Id, Role = UserRole.Responder, Email = "report@fixture.test", Name = "Fixture" };
        org.Settings[AiProviderSettings.SettingsKey] = JsonSerializer.Serialize(new AiProviderSettings(true, "ollama", "gemma3:4b"));
        org.Settings[SummarySchedule.SettingsKey] = JsonSerializer.Serialize(new SummarySchedule(true, false, new TimeOnly(9, 0), [recipient.Id], true));
        var now = new DateTimeOffset(2026, 11, 16, 10, 0, 0, TimeSpan.Zero);
        using var setup = root.CreateScope();
        setup.ServiceProvider.GetRequiredService<OrgContext>().Set(org.Id);
        var db = setup.ServiceProvider.GetRequiredService<KellaDbContext>();
        db.AddRange(org, recipient, new Incident
        {
            OrganizationId = org.Id, Number = 21, Type = "mail", Title = "Fixture incident", OpenedAt = now.AddDays(-1),
        });
        await db.SaveChangesAsync(ct);
        var transmission = CaptureAsync();
        var worker = new ReportSummaryWorker(root.GetRequiredService<IServiceScopeFactory>(),
            root.GetRequiredService<SmtpNotification>(),
            root.GetRequiredService<Microsoft.Extensions.Configuration.IConfiguration>(),
            NullLogger<ReportSummaryWorker>.Instance);
        await worker.ProcessOnceAsync(now, ct);
        await worker.ProcessOnceAsync(now, ct);
        var item = await db.ReportSummaryDeliveries.AsNoTracking().SingleAsync(ct);
        Assert.Equal("sent", item.Status);
        Assert.Equal(1, item.Attempts);
        Assert.Equal("daily:2026-11-15", item.PeriodKey);
        var transcript = await transmission;
        Assert.Contains("RCPT TO:<report@fixture.test>", transcript);
        Assert.Contains("Kella operational summary", transcript);
        Assert.Contains("INC-21", item.Body);
        Assert.DoesNotContain("AI-generated", item.Body);

        async Task<string> CaptureAsync()
        {
            using var connection = await listener.AcceptTcpClientAsync(ct);
            await using var stream = connection.GetStream();
            using var reader = new StreamReader(stream);
            await using var writer = new StreamWriter(stream, Encoding.ASCII) { NewLine = "\r\n", AutoFlush = true };
            await writer.WriteLineAsync("220 loopback");
            var lines = new List<string>();
            var readingBody = false;
            while (await reader.ReadLineAsync(ct) is { } line)
            {
                lines.Add(line);
                if (readingBody && line != ".") continue;
                readingBody = line == "DATA";
                await writer.WriteLineAsync(line switch { "DATA" => "354 End with dot", "QUIT" => "221 Bye", _ => "250 Ok" });
                if (line == "QUIT") break;
            }
            return string.Join('\n', lines);
        }
    }
}
