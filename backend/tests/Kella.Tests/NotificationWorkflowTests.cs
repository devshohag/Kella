using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Alerting;
using Kella.Infrastructure.Data;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Kella.Tests;

public class NotificationWorkflowTests
{
    private const string MetaSecret = "fixture-meta-secret";
    private const string VoiceSecret = "fixture-voice-secret";
    private const string Account = "AC00000000000000000000000000000001";
    private const string Phone = "+15550102030";
    private const string VoiceSid = "CA00000000000000000000000000000001";

    [Fact]
    public async Task Smtp_sends_to_registered_recipient_on_a_local_mail_server()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var received = CaptureMailAsync();
        var channel = new SmtpNotification(Options(new()
        {
            ["Kella:Smtp:Host"] = "127.0.0.1", ["Kella:Smtp:Port"] = port.ToString(),
            ["Kella:Smtp:From"] = "kella@example.test", ["Kella:Smtp:StartTls"] = "false",
        }));
        await channel.DeliverAsync(new User { Email = "responder@example.test", Name = "Responder" },
            new AlertMessage(Guid.NewGuid(), 42, Severity.Critical, "Mail incident", "Fixture details", []), deadline.Token);
        var transcript = await received;
        Assert.Contains("RCPT TO:<responder@example.test>", transcript);
        Assert.Contains("Subject: Kella Critical INC-42", transcript);
        Assert.DoesNotContain("AUTH ", transcript);

        async Task<string> CaptureMailAsync()
        {
            using var connection = await listener.AcceptTcpClientAsync(deadline.Token);
            await using var stream = connection.GetStream();
            using var reader = new StreamReader(stream);
            await using var writer = new StreamWriter(stream, Encoding.ASCII) { NewLine = "\r\n", AutoFlush = true };
            await writer.WriteLineAsync("220 loopback ESMTP");
            var lines = new List<string>();
            var inData = false;
            while (await reader.ReadLineAsync(deadline.Token) is { } line)
            {
                lines.Add(line);
                if (inData && line != ".") continue;
                inData = line == "DATA";
                await writer.WriteLineAsync(line switch { "DATA" => "354 End with dot", "QUIT" => "221 Bye", _ => "250 Ok" });
                if (line == "QUIT") break;
            }
            return string.Join('\n', lines);
        }
    }

    [Fact]
    public async Task WhatsApp_and_voice_request_contracts_include_recipient_and_distinct_provider_receipts()
    {
        var org = Guid.NewGuid();
        var delivery = Guid.NewGuid();
        var handler = new FixtureHttp();
        using var client = new NotificationHttpClient(new HttpClient(handler));
        var options = Options(ProviderSettings(org));
        var user = new User { OrganizationId = org, Phone = Phone, Email = "test@example.test", Name = "Test" };
        var message = new AlertMessage(Guid.NewGuid(), 42, Severity.Critical, "Fixture", "Fixture evidence", [],
            OrganizationId: org, DeliveryId: delivery);
        Assert.Equal("wamid.fixture", await new WhatsAppNotification(options, client).DeliverAsync(user, message, default));
        Assert.Equal(VoiceSid, await new TwilioNotification(options, client).DeliverAsync(user, message, default));
        using var whatsapp = JsonDocument.Parse(handler.Requests[0].Body);
        Assert.Equal("graph.facebook.com", handler.Requests[0].Uri.Host);
        Assert.Equal(Phone[1..], whatsapp.RootElement.GetProperty("to").GetString());
        Assert.Equal("incident_fixture", whatsapp.RootElement.GetProperty("template").GetProperty("name").GetString());
        Assert.Equal("api.twilio.com", handler.Requests[1].Uri.Host);
        var twilio = WebUtility.UrlDecode(handler.Requests[1].Body);
        Assert.Contains($"To={Phone}", twilio);
        Assert.Contains($"{delivery:D}/ack", twilio);
        Assert.Contains($"{delivery:D}/status", twilio);
        Assert.Contains("StatusCallbackEvent=completed", twilio);
    }

    [Fact]
    public async Task Signed_provider_callbacks_require_the_registered_receipt_and_acknowledge_only_once()
    {
        var org = Guid.NewGuid();
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:Postgres", "");
            b.UseSetting("Nats:Url", "");
            b.UseSetting("Kella:RunPipelineInApi", "false");
            b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
            foreach (var configuration in ProviderSettings(org)) b.UseSetting(configuration.Key, configuration.Value);
        });
        using var http = factory.CreateClient();
        using var scope = factory.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        db.Organizations.Add(new Organization { Id = org, Name = "Fixture org" });
        var responder = new User { OrganizationId = org, Name = "Responder", Email = "reply@example.test", Phone = Phone, Role = UserRole.Admin };
        db.Users.Add(responder);
        var incident = new Incident { OrganizationId = org, Number = 42, Type = "mail", Title = "Fixture" };
        var voiceIncident = new Incident { OrganizationId = org, Number = 43, Type = "voice", Title = "Voice fixture" };
        db.Incidents.AddRange(incident, voiceIncident);
        var call = new AlertDelivery
        {
            OrganizationId = org, IncidentId = voiceIncident.Id, UserId = responder.Id, Channel = "voice", Destination = Phone,
            Recipient = responder.Email, ProviderId = VoiceSid, Status = "sent", SentAt = DateTimeOffset.UtcNow,
        };
        db.AlertDeliveries.AddRange(call, new AlertDelivery
        {
            OrganizationId = org, IncidentId = incident.Id, UserId = responder.Id, Channel = "whatsapp", Destination = Phone,
            Recipient = responder.Email, ProviderId = "wamid.fixture", Status = "sent", SentAt = DateTimeOffset.UtcNow,
        });
        await db.SaveChangesAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, await WhatsAppAsync(Phone[1..], "bad", sign: false));
        Assert.Equal(HttpStatusCode.OK, await WhatsAppAsync("15550102031", "wrong-sender", sign: true));
        Assert.Null((await db.Incidents.AsNoTracking().SingleAsync(i => i.Id == incident.Id)).AcknowledgedAt);
        Assert.Equal(HttpStatusCode.OK, await WhatsAppAsync(Phone[1..], "reply-1", sign: true));
        Assert.Equal(HttpStatusCode.OK, await WhatsAppAsync(Phone[1..], "reply-1", sign: true));
        Assert.Equal(1, await db.NotificationReplies.CountAsync());
        Assert.Equal("whatsapp:reply@example.test", (await db.Incidents.AsNoTracking().SingleAsync(i => i.Id == incident.Id)).AcknowledgedBy);

        Assert.Equal(HttpStatusCode.OK, await VoiceAsync("status", "CallStatus", "completed", sign: true));
        Assert.Equal("completed", (await db.AlertDeliveries.AsNoTracking().SingleAsync(d => d.Id == call.Id)).ProviderOutcome);
        Assert.Equal(HttpStatusCode.Unauthorized, await VoiceAsync("ack", "Digits", "1", sign: false));
        Assert.Null((await db.Incidents.AsNoTracking().SingleAsync(i => i.Id == voiceIncident.Id)).AcknowledgedAt);
        Assert.Equal(HttpStatusCode.OK, await VoiceAsync("ack", "Digits", "1", sign: true));
        Assert.Equal(HttpStatusCode.OK, await VoiceAsync("ack", "Digits", "1", sign: true));
        Assert.Equal("voice:reply@example.test", (await db.Incidents.AsNoTracking().SingleAsync(i => i.Id == voiceIncident.Id)).AcknowledgedBy);
        Assert.Equal(2, await db.AuditLog.CountAsync(a => a.Verb == "incident.acknowledged"));

        async Task<HttpStatusCode> WhatsAppAsync(string sender, string eventId, bool sign)
        {
            var payload = JsonSerializer.Serialize(new { entry = new[] { new { changes = new[] { new
            {
                field = "messages", value = new
                {
                    metadata = new { phone_number_id = "555" },
                    messages = new[] { new { id = eventId, from = sender, type = "text", context = new { id = "wamid.fixture" }, text = new { body = "ack" } } },
                },
            } } } } });
            var digest = HMACSHA256.HashData(Encoding.UTF8.GetBytes(MetaSecret), Encoding.UTF8.GetBytes(payload));
            using var request = new HttpRequestMessage(HttpMethod.Post, $"/api/hooks/whatsapp/{org:D}")
            { Content = new StringContent(payload, Encoding.UTF8, "application/json") };
            request.Headers.Add("X-Hub-Signature-256", sign ? "sha256=" + Convert.ToHexStringLower(digest) : "invalid");
            using var response = await http.SendAsync(request);
            return response.StatusCode;
        }

        async Task<HttpStatusCode> VoiceAsync(string operation, string key, string value, bool sign)
        {
            var path = $"/api/hooks/voice/{org:D}/{call.Id:D}/{operation}";
            var fields = new SortedDictionary<string, string>(StringComparer.Ordinal)
            {
                ["AccountSid"] = Account, ["CallSid"] = VoiceSid, ["To"] = Phone, [key] = value,
            };
            var signed = "https://kella.example.test" + path + string.Concat(fields.Select(p => p.Key + p.Value));
            var digest = HMACSHA1.HashData(Encoding.UTF8.GetBytes(VoiceSecret), Encoding.UTF8.GetBytes(signed));
            using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new FormUrlEncodedContent(fields) };
            request.Headers.Add("X-Twilio-Signature", sign ? Convert.ToBase64String(digest) : "invalid");
            using var response = await http.SendAsync(request);
            return response.StatusCode;
        }
    }

    [Fact]
    public void Quiet_hours_follow_the_organization_timezone_and_urgent_incidents_bypass_them()
    {
        var zone = OperatingSystem.IsWindows() ? "Bangladesh Standard Time" : "Asia/Dhaka";
        var policy = new NotificationPolicy(zone, new(22, 0), new(7, 0), [], [], 5);
        var now = new DateTimeOffset(2026, 11, 15, 20, 0, 0, TimeSpan.Zero);
        Assert.True(policy.IsValid());
        Assert.Equal(now.AddHours(5), policy.NextAllowed(now, Severity.Warning));
        Assert.Equal(now, policy.NextAllowed(now, Severity.Critical));
        Assert.Equal(now, policy.NextAllowed(now, Severity.Down));
    }

    [Fact]
    public async Task Retry_reloads_a_persisted_delivery_and_escalation_contacts_the_backup_once()
    {
        var channel = new RetryEmail();
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:Postgres", "");
            b.UseSetting("Nats:Url", "");
            b.UseSetting("Kella:RunPipelineInApi", "false");
            b.ConfigureServices(services =>
            {
                services.RemoveAll<IAlertChannel>();
                services.AddSingleton<IAlertChannel>(channel);
            });
        });
        var primary = new User { Email = "primary@example.test", Name = "Primary", Role = UserRole.Responder };
        var backup = new User { Email = "backup@example.test", Name = "Backup", Role = UserRole.Responder };
        var org = new Organization { Name = "On-call fixture" };
        primary.OrganizationId = backup.OrganizationId = org.Id;
        org.Settings[NotificationPolicy.SettingsKey] = JsonSerializer.Serialize(new NotificationPolicy("UTC", null, null, [primary.Id], [backup.Id], 1));
        var incident = new Incident { OrganizationId = org.Id, Number = 61, Severity = Severity.Critical, Type = "mail",
            Title = "Escalation fixture", OpenedAt = DateTimeOffset.UtcNow.AddMinutes(-5) };
        Guid deliveryId;
        using (var initial = factory.Services.CreateScope())
        {
            initial.ServiceProvider.GetRequiredService<OrgContext>().Set(org.Id);
            var db = initial.ServiceProvider.GetRequiredService<KellaDbContext>();
            db.Organizations.Add(org);
            db.Users.AddRange(primary, backup);
            db.Incidents.Add(incident);
            await db.SaveChangesAsync();
            await initial.ServiceProvider.GetRequiredService<IAlertRouter>().RouteAsync(incident, default);
            var row = await db.AlertDeliveries.AsNoTracking().SingleAsync(d => d.Channel == "email");
            deliveryId = row.Id;
            Assert.Equal("pending", row.Status);
            Assert.NotNull(row.NextAttemptAt);
            Assert.Equal(1, row.Attempts);
        }

        using (var retry = factory.Services.CreateScope())
        {
            retry.ServiceProvider.GetRequiredService<OrgContext>().Set(org.Id);
            await retry.ServiceProvider.GetRequiredService<AlertDispatcher>().DispatchAsync(deliveryId, DateTimeOffset.UtcNow.AddMinutes(3), default);
            var db = retry.ServiceProvider.GetRequiredService<KellaDbContext>();
            var row = await db.AlertDeliveries.AsNoTracking().SingleAsync(d => d.Id == deliveryId);
            Assert.Equal("sent", row.Status);
            Assert.Equal(2, row.Attempts);
        }

        var worker = new AlertDeliveryWorker(factory.Services.GetRequiredService<IServiceScopeFactory>(), NullLogger<AlertDeliveryWorker>.Instance);
        await worker.ProcessAsync(default);
        await worker.ProcessAsync(default);
        Assert.Equal(new[] { primary.Email, primary.Email, backup.Email }, channel.Recipients);
    }

    private sealed class RetryEmail : IAlertChannel
    {
        public AlertChannelKind Kind => AlertChannelKind.Email;
        public List<string> Recipients { get; } = [];
        public Task<long?> SendAsync(User recipient, AlertMessage message, CancellationToken ct)
        {
            Recipients.Add(recipient.Email);
            if (Recipients.Count == 1) throw new HttpRequestException(null, null, HttpStatusCode.TooManyRequests);
            return Task.FromResult<long?>(null);
        }
    }

    [Fact]
    public async Task Incident_lifecycle_rejects_stale_updates_and_foreign_assignments()
    {
        const string password = "fixture-owner-password";
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:Postgres", "");
            b.UseSetting("Nats:Url", "");
            b.UseSetting("Kella:RunPipelineInApi", "false");
            b.UseSetting("Kella:DevOrg:Enabled", "false");
            b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
            b.UseSetting("Kella:Seed:OwnerPassword", password);
            b.UseSetting("Kella:Seed:OwnerEmail", "owner@fixture.test");
        });
        using var http = factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost") });
        http.DefaultRequestHeaders.Add("X-Kella-Request", "1");
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var owner = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.Email == "owner@fixture.test");
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(owner.OrganizationId);
        owner.Role = UserRole.Responder;
        var incident = new Incident { OrganizationId = owner.OrganizationId, Number = 42, Severity = Severity.Warning, Type = "mail", Title = "Fixture" };
        var other = new Organization { Name = "Other organization" };
        var foreign = new User { OrganizationId = other.Id, Name = "Other responder", Email = "other@example.test", Role = UserRole.Responder };
        db.Organizations.Add(other);
        db.Users.Add(foreign);
        db.Incidents.Add(incident);
        await db.SaveChangesAsync();
        (await http.PostAsJsonAsync("/api/auth/login", new { email = owner.Email, password })).EnsureSuccessStatusCode();

        var original = incident.UpdatedAt;
        Assert.Equal(HttpStatusCode.BadRequest, await ChangeAsync("assign", original, foreign.Id));
        Assert.Equal(HttpStatusCode.NoContent, await ChangeAsync("assign", original, owner.Id));
        Assert.Equal(HttpStatusCode.Conflict, await ChangeAsync("contain", original));
        Assert.Equal(HttpStatusCode.NoContent, await ChangeAsync("contain", (await SnapshotAsync()).UpdatedAt));
        Assert.Equal(IncidentStatus.Contained, (await SnapshotAsync()).Status);
        Assert.Equal(HttpStatusCode.NoContent, await ChangeAsync("resolve", (await SnapshotAsync()).UpdatedAt));
        Assert.Equal(HttpStatusCode.NoContent, await ChangeAsync("reopen", (await SnapshotAsync()).UpdatedAt));
        Assert.Equal(IncidentStatus.Open, (await SnapshotAsync()).Status);
        Assert.Equal(HttpStatusCode.NoContent, await ChangeAsync("acknowledge", (await SnapshotAsync()).UpdatedAt));
        Assert.Equal(5, await db.AuditLog.CountAsync(a => a.Target == $"incident:{incident.Id}"));
        var listed = await http.GetFromJsonAsync<JsonElement>("/api/incidents?search=INC-42&severity=Warning&limit=1");
        Assert.Equal(incident.Id, listed[0].GetProperty("id").GetGuid());

        Task<Incident> SnapshotAsync() => db.Incidents.AsNoTracking().SingleAsync(i => i.Id == incident.Id);
        async Task<HttpStatusCode> ChangeAsync(string operation, DateTimeOffset updatedAt, Guid? assignedToId = null)
        {
            using var response = await http.PostAsJsonAsync($"/api/incidents/{incident.Id}/lifecycle", new { operation, updatedAt, assignedToId });
            return response.StatusCode;
        }
    }

    private static NotificationOptions Options(Dictionary<string, string?> settings) =>
        new(new ConfigurationBuilder().AddInMemoryCollection(settings).Build());

    private static Dictionary<string, string?> ProviderSettings(Guid org) => new()
    {
        ["Kella:WhatsApp:OrganizationId"] = org.ToString(),
        ["Kella:WhatsApp:PhoneId"] = "555", ["Kella:WhatsApp:Version"] = "v22.0",
        ["Kella:WhatsApp:Token"] = "fixture-only", ["Kella:WhatsApp:Template"] = "incident_fixture",
        ["Kella:WhatsApp:Language"] = "en_US", ["Kella:WhatsApp:AppSecret"] = MetaSecret,
        ["Kella:WhatsApp:VerifyToken"] = "fixture-verify",
        ["Kella:Voice:AccountSid"] = Account, ["Kella:Voice:AuthToken"] = VoiceSecret,
        ["Kella:Voice:From"] = "+15550102000", ["Kella:Voice:CallbackBase"] = "https://kella.example.test",
    };

    private sealed class FixtureHttp : HttpMessageHandler
    {
        public List<(Uri Uri, string Body)> Requests { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add((request.RequestUri!, await request.Content!.ReadAsStringAsync(cancellationToken)));
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = request.RequestUri!.Host == "graph.facebook.com"
                    ? JsonContent.Create(new { messages = new[] { new { id = "wamid.fixture" } } })
                    : JsonContent.Create(new { sid = VoiceSid }),
            };
        }
    }
}
