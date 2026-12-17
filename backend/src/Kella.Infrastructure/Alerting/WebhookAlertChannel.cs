using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;

namespace Kella.Infrastructure.Alerting;

/// <summary>
/// Organization webhook alert destinations (Lite step L8): Slack, Discord and a
/// generic signed webhook. URLs are SSRF-guarded: HTTPS only, known hosts for
/// Slack/Discord, and DNS answers must not be private/loopback/link-local.
/// </summary>
public sealed class WebhookAlertChannel(NotificationHttpClient client)
{
    public static bool IsOrgWebhookKind(AlertChannelKind kind) =>
        kind is AlertChannelKind.Slack or AlertChannelKind.Discord or AlertChannelKind.Webhook;

    public static string? ValidateUrl(string kind, string? url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return "Enter a valid webhook URL.";
        if (uri.Scheme != Uri.UriSchemeHttps) return "Webhook URLs must use HTTPS.";
        if (uri.UserInfo.Length > 0 || uri.Fragment.Length > 0) return "Webhook URL must not contain credentials or a fragment.";
        var host = uri.Host.ToLowerInvariant();
        if (kind == "slack" && host != "hooks.slack.com") return "Slack webhook URLs must be on hooks.slack.com.";
        if (kind == "discord" && host is not ("discord.com" or "discordapp.com") ||
            kind == "discord" && !uri.AbsolutePath.StartsWith("/api/webhooks/", StringComparison.Ordinal))
            return "Discord webhook URLs must be discord.com/api/webhooks/… URLs.";
        if (IPAddress.TryParse(host, out var ip) && !IsPublic(ip)) return "Webhook URL must not point to a private address.";
        if (host is "localhost" || host.EndsWith(".local", StringComparison.Ordinal) ||
            host.EndsWith(".internal", StringComparison.Ordinal))
            return "Webhook URL must not point to a private address.";
        return null;
    }

    public static bool IsPublic(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return false;
        var bytes = ip.GetAddressBytes();
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            return bytes[0] switch
            {
                0 or 10 or 127 => false,
                172 => bytes[1] is < 16 or > 31,
                192 => bytes[1] != 168,
                169 => bytes[1] != 254,
                100 => bytes[1] is < 64 or > 127,
                >= 224 => false,
                _ => true,
            };
        return !ip.IsIPv6LinkLocal && !ip.IsIPv6SiteLocal && !ip.IsIPv6Multicast &&
               !(bytes[0] == 0xfc || bytes[0] == 0xfd);
    }

    public async Task SendAsync(OrgAlertChannel channel, AlertMessage message, CancellationToken ct)
    {
        var error = ValidateUrl(channel.Kind, channel.Url);
        if (error is not null) throw new InvalidOperationException(error);
        var uri = new Uri(channel.Url);
        // Resolve and refuse private answers (DNS rebinding / SSRF guard).
        var addresses = await Dns.GetHostAddressesAsync(uri.Host, ct);
        if (addresses.Length == 0 || addresses.Any(a => !IsPublic(a)))
            throw new InvalidOperationException("Webhook host resolves to a private address.");

        var text = TelegramAlertChannel.Format(message with { ReplyOptions = [] });
        var payload = channel.Kind switch
        {
            "slack" => JsonSerializer.Serialize(new { text }),
            "discord" => JsonSerializer.Serialize(new { content = text.Length > 1900 ? text[..1900] : text }),
            _ => JsonSerializer.Serialize(new
            {
                @event = "kella.alert",
                incidentId = message.IncidentId,
                incidentNumber = message.IncidentNumber,
                severity = message.Severity.ToString(),
                title = message.Title,
                body = message.Body,
                organizationId = message.OrganizationId,
                deliveryId = message.DeliveryId,
            }),
        };
        using var request = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json"),
        };
        if (channel.Kind == "webhook" && !string.IsNullOrEmpty(channel.Secret))
        {
            var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
            var signed = Encoding.UTF8.GetBytes(timestamp + ".").Concat(Encoding.UTF8.GetBytes(payload)).ToArray();
            var signature = Convert.ToHexString(
                HMACSHA256.HashData(Encoding.UTF8.GetBytes(channel.Secret), signed)).ToLowerInvariant();
            request.Headers.Add("X-Kella-Timestamp", timestamp);
            request.Headers.Add("X-Kella-Signature", signature);
        }
        using var response = await client.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"Webhook returned {(int)response.StatusCode}.", null, response.StatusCode);
    }
}
