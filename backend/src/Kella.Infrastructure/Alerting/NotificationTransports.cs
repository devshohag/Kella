using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Mail;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Kella.Core;
using Kella.Core.Domain;
using Microsoft.Extensions.Configuration;

namespace Kella.Infrastructure.Alerting;

public interface INotificationTransport : IAlertChannel
{
    bool Configured { get; }
    Task<string?> DeliverAsync(User user, AlertMessage message, CancellationToken ct);

    async Task<long?> IAlertChannel.SendAsync(User recipient, AlertMessage message, CancellationToken ct)
    {
        await DeliverAsync(recipient, message, ct);
        return null;
    }
}

public sealed record NotificationOptions(IConfiguration Configuration)
{
    public string Value(string key) => Configuration["Kella:" + key] ?? "";
    public bool Has(params string[] keys) => keys.All(key => !string.IsNullOrWhiteSpace(Value(key)));

    public string? VoiceCallback(Guid organization, Guid delivery, string operation) =>
        Uri.TryCreate(Value("Voice:CallbackBase"), UriKind.Absolute, out var address) &&
        address.Scheme == Uri.UriSchemeHttps && address.IsDefaultPort && address.UserInfo.Length == 0 &&
        address.Query.Length == 0 && address.Fragment.Length == 0
            ? address.AbsoluteUri.TrimEnd('/') + $"/api/hooks/voice/{organization:D}/{delivery:D}/{operation}"
            : null;

    public static bool ValidPhone(string? value) => value is { Length: >= 8 and <= 16 } &&
        value[0] == '+' && value[1] is >= '1' and <= '9' && value[1..].All(char.IsAsciiDigit);
}

public sealed class SmtpNotification(NotificationOptions options) : INotificationTransport
{
    public AlertChannelKind Kind => AlertChannelKind.Email;
    public bool Configured => options.Has("Smtp:Host", "Smtp:From") &&
        int.TryParse(options.Value("Smtp:Port"), out var port) && port is > 0 and <= 65535;

    public async Task<string?> DeliverAsync(User user, AlertMessage message, CancellationToken ct)
    {
        await SendMailAsync(user.Email, $"Kella {message.Severity} INC-{message.IncidentNumber}",
            TelegramAlertChannel.Format(message with { ReplyOptions = [] }), ct);
        return null;
    }

    public async Task SendMailAsync(string recipient, string subject, string body, CancellationToken ct)
    {
        if (!Configured) throw new InvalidOperationException("SMTP is not configured.");
        var username = options.Value("Smtp:Username");
        using var client = new SmtpClient(options.Value("Smtp:Host"), int.Parse(options.Value("Smtp:Port")))
        {
            EnableSsl = !string.Equals(options.Value("Smtp:StartTls"), "false", StringComparison.OrdinalIgnoreCase),
            Credentials = username.Length == 0 ? null : new NetworkCredential(username, options.Value("Smtp:Password")),
        };
        if (username.Length > 0 && !client.EnableSsl)
            throw new InvalidOperationException("SMTP credentials require STARTTLS.");
        using var mail = new MailMessage(options.Value("Smtp:From"), recipient)
        {
            Subject = subject,
            Body = body,
        };
        await client.SendMailAsync(mail, ct);
    }
}

public sealed class NotificationHttpClient(HttpClient client) : IDisposable
{
    public Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => client.SendAsync(request, ct);
    public Task<HttpResponseMessage> SendHeadersAsync(HttpRequestMessage request, CancellationToken ct) =>
        client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
    public void Dispose() => client.Dispose();
}

public sealed class WhatsAppNotification(NotificationOptions options, NotificationHttpClient client) : INotificationTransport
{
    public AlertChannelKind Kind => AlertChannelKind.WhatsApp;
    public bool Configured => options.Has("WhatsApp:Token", "WhatsApp:PhoneId", "WhatsApp:Version",
        "WhatsApp:Template", "WhatsApp:Language", "WhatsApp:AppSecret", "WhatsApp:VerifyToken") &&
        Guid.TryParse(options.Value("WhatsApp:OrganizationId"), out _) &&
        options.Value("WhatsApp:PhoneId").All(char.IsAsciiDigit) &&
        System.Text.RegularExpressions.Regex.IsMatch(options.Value("WhatsApp:Version"), @"^v[0-9]+\.[0-9]+$");

    public async Task<string?> DeliverAsync(User user, AlertMessage message, CancellationToken ct)
    {
        if (!Configured || !NotificationOptions.ValidPhone(user.Phone) ||
            !Guid.TryParse(options.Value("WhatsApp:OrganizationId"), out var owner) || owner != user.OrganizationId)
            throw new InvalidOperationException("WhatsApp is not configured for this recipient.");
        var choices = string.Join(" · ", message.ReplyOptions.Select((label, index) => $"{index + 1} {Compact(label, 40)}"));
        var text = $"Kella {message.Severity} INC-{message.IncidentNumber}: {Compact(message.Title, 100)}. " +
            $"{Compact(message.Body, 260)} Reply ack or status." + (choices.Length == 0 ? "" : $" Approval choices: {choices}");
        return await SendAsync(new
        {
            messaging_product = "whatsapp",
            to = user.Phone![1..],
            type = "template",
            template = new
            {
                name = options.Value("WhatsApp:Template"),
                language = new { code = options.Value("WhatsApp:Language") },
                components = new[] { new { type = "body", parameters = new[] { new { type = "text", text } } } },
            },
        }, ct);
    }

    public async Task ReplyStatusAsync(string phone, string replyTo, string text, CancellationToken ct)
    {
        await SendAsync(new
        {
            messaging_product = "whatsapp", to = phone[1..], type = "text",
            context = new { message_id = replyTo },
            text = new { body = text.Length <= 3000 ? text : text[..3000] },
        }, ct);
    }

    private static string Compact(string value, int limit)
    {
        var text = string.Join(' ', value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        return text.Length <= limit ? text : text[..(char.IsHighSurrogate(text[limit - 1]) ? limit - 1 : limit)] + "…";
    }

    private async Task<string> SendAsync(object payload, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post,
            $"https://graph.facebook.com/{options.Value("WhatsApp:Version")}/{options.Value("WhatsApp:PhoneId")}/messages");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", options.Value("WhatsApp:Token"));
        request.Content = JsonContent.Create(payload);
        using var response = await client.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        using var result = await response.Content.ReadFromJsonAsync<JsonDocument>(ct);
        return result?.RootElement.GetProperty("messages")[0].GetProperty("id").GetString()
            ?? throw new InvalidOperationException("WhatsApp response did not contain a message identifier.");
    }
}

public sealed class TwilioNotification(NotificationOptions options, NotificationHttpClient client) : INotificationTransport
{
    public AlertChannelKind Kind => AlertChannelKind.Voice;
    public bool Configured => options.Has("Voice:AccountSid", "Voice:AuthToken") &&
        System.Text.RegularExpressions.Regex.IsMatch(options.Value("Voice:AccountSid"), "^AC[0-9a-fA-F]{32}$") &&
        NotificationOptions.ValidPhone(options.Value("Voice:From")) &&
        options.VoiceCallback(Guid.Empty, Guid.Empty, "ack") is not null;

    public async Task<string?> DeliverAsync(User user, AlertMessage message, CancellationToken ct)
    {
        if (!Configured || !NotificationOptions.ValidPhone(user.Phone))
            throw new InvalidOperationException("Voice calls are not configured for this recipient.");
        var account = options.Value("Voice:AccountSid");
        var isTest = message.DeliveryId is null;
        var say = new XElement("Say", isTest ? "This is a Kella alert configuration test." :
            $"Kella {message.Severity} alert. Incident {message.IncidentNumber}. Press one to acknowledge.");
        var twiml = new XElement("Response", isTest ? say : new XElement("Gather", new XAttribute("numDigits", 1),
            new XAttribute("action", options.VoiceCallback(message.OrganizationId!.Value, message.DeliveryId!.Value, "ack")!),
            new XAttribute("method", "POST"), say));
        var fields = new List<KeyValuePair<string, string>>
        {
            new("From", options.Value("Voice:From")), new("To", user.Phone!), new("Twiml", twiml.ToString(SaveOptions.DisableFormatting)),
        };
        if (!isTest)
        {
            fields.Add(new("StatusCallback", options.VoiceCallback(message.OrganizationId!.Value, message.DeliveryId!.Value, "status")!));
            foreach (var state in new[] { "initiated", "ringing", "answered", "completed" })
                fields.Add(new("StatusCallbackEvent", state));
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, $"https://api.twilio.com/2010-04-01/Accounts/{account}/Calls.json");
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes(account + ":" + options.Value("Voice:AuthToken"))));
        request.Content = new FormUrlEncodedContent(fields);
        using var response = await client.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        using var result = await response.Content.ReadFromJsonAsync<JsonDocument>(ct);
        return result?.RootElement.GetProperty("sid").GetString()
            ?? throw new InvalidOperationException("Voice response did not contain a call identifier.");
    }
}
