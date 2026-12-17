using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure.Alerting;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Microsoft.Extensions.Configuration;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Kella.Tests;

public sealed class OrgAlertChannelTests
{
    [Theory]
    [InlineData("slack", "https://hooks.slack.com/services/T/B/x", true)]
    [InlineData("slack", "https://evil.example.com/hook", false)]
    [InlineData("discord", "https://discord.com/api/webhooks/1/token", true)]
    [InlineData("discord", "https://discord.com/other", false)]
    [InlineData("webhook", "https://example.com/hook", true)]
    [InlineData("webhook", "http://example.com/hook", false)]
    [InlineData("webhook", "https://127.0.0.1/hook", false)]
    [InlineData("webhook", "https://169.254.169.254/latest/meta-data", false)]
    [InlineData("webhook", "https://10.0.0.5/hook", false)]
    [InlineData("webhook", "https://192.168.1.1/hook", false)]
    [InlineData("webhook", "https://localhost/hook", false)]
    [InlineData("webhook", "https://user:pass@example.com/hook", false)]
    public void WebhookUrlsAreSsrfGuarded(string kind, string url, bool valid)
        => Assert.Equal(valid, WebhookAlertChannel.ValidateUrl(kind, url) is null);

    private sealed class Capture : HttpMessageHandler
    {
        public string? Body;
        public HttpRequestMessage? Request;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Request = request;
            Body = await request.Content!.ReadAsStringAsync(ct);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    [Fact]
    public async Task GenericWebhookPayloadIsSigned()
    {
        var capture = new Capture();
        var channel = new WebhookAlertChannel(new NotificationHttpClient(
            new HttpClient(capture) { Timeout = TimeSpan.FromSeconds(5) }));
        var orgId = Guid.NewGuid();
        await channel.SendAsync(new OrgAlertChannel
        {
            OrganizationId = orgId, Kind = "webhook", Url = "https://example.com/hook", Secret = "s3cret",
        }, new AlertMessage(Guid.NewGuid(), 7, Severity.Critical, "Down", "Server down.", [],
            OrganizationId: orgId), CancellationToken.None);
        using var doc = JsonDocument.Parse(capture.Body!);
        Assert.Equal("kella.alert", doc.RootElement.GetProperty("event").GetString());
        var timestamp = capture.Request!.Headers.GetValues("X-Kella-Timestamp").Single();
        var expected = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes("s3cret"),
            Encoding.UTF8.GetBytes(timestamp + "." + capture.Body))).ToLowerInvariant();
        Assert.Equal(expected, capture.Request.Headers.GetValues("X-Kella-Signature").Single());
    }

    [Fact]
    public async Task RouterCreatesSlackDeliveryWithoutUser()
    {
        var ct = CancellationToken.None;
        var config = new ConfigurationBuilder().Build();
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(config).AddLogging().AddKellaInfrastructure(config);
        await using var root = services.BuildServiceProvider();
        using var scope = root.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var org = new Organization { Name = "Fixture" };
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org.Id);
        db.Add(org);
        db.OrgAlertChannels.Add(new OrgAlertChannel
        {
            OrganizationId = org.Id, Kind = "slack", Name = "ops",
            Url = "https://hooks.slack.com/services/T/B/x",
        });
        var incident = new Incident
        {
            OrganizationId = org.Id, Number = 1, Type = "host", Title = "Down",
            Severity = Severity.Warning, OpenedAt = DateTimeOffset.UtcNow,
        };
        db.Add(incident);
        await db.SaveChangesAsync(ct);
        await scope.ServiceProvider.GetRequiredService<IAlertRouter>().RouteAsync(incident, ct);
        var delivery = await db.AlertDeliveries.AsNoTracking()
            .SingleAsync(d => d.Channel == "slack", ct);
        Assert.Contains(delivery.Status, new[] { "pending", "sent", "failed" });
        Assert.Null(delivery.UserId);
        Assert.Equal("https://hooks.slack.com/services/T/B/x", delivery.Destination);
    }
}
