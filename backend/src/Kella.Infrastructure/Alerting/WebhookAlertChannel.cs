using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;

namespace Kella.Infrastructure.Alerting;

/// <summary>
/// Organization webhook alert destinations (Lite step L8): Slack, Discord,
/// Microsoft Teams, Google Chat, PagerDuty, Opsgenie and a generic signed
/// webhook. URLs are SSRF-guarded: HTTPS only, known hosts for the named
/// presets, and DNS answers must not be private/loopback/link-local.
/// Preset payload shapes follow each vendor's documented webhook format
/// (Teams Adaptive Card, Google Chat text, PagerDuty Events API v2,
/// Opsgenie Alerts API v2); they are unverified against live vendor
/// endpoints until a real workspace receives a test alert. PagerDuty's
/// routing key and Opsgenie's API key are stored in the channel secret.
/// </summary>
public sealed class WebhookAlertChannel(NotificationHttpClient client)
{
    public static bool IsOrgWebhookKind(AlertChannelKind kind) =>
        kind is AlertChannelKind.Slack or AlertChannelKind.Discord or AlertChannelKind.Webhook
            or AlertChannelKind.Teams or AlertChannelKind.GoogleChat
            or AlertChannelKind.PagerDuty or AlertChannelKind.Opsgenie;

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
        // Legacy Teams connectors live on *.webhook.office.com; the newer
        // Workflows webhooks live on *.logic.azure.com.
        if (kind == "teams" && !host.EndsWith(".webhook.office.com", StringComparison.Ordinal) &&
            !host.EndsWith(".logic.azure.com", StringComparison.Ordinal))
            return "Teams webhook URLs must be on webhook.office.com or logic.azure.com.";
        if (kind == "googlechat" && (host != "chat.googleapis.com" ||
            !uri.AbsolutePath.StartsWith("/v1/spaces/", StringComparison.Ordinal)))
            return "Google Chat webhook URLs must be chat.googleapis.com/v1/spaces/… URLs.";
        if (kind == "pagerduty" && (host != "events.pagerduty.com" ||
            uri.AbsolutePath != "/v2/enqueue"))
            return "PagerDuty URLs must be https://events.pagerduty.com/v2/enqueue.";
        if (kind == "opsgenie" && (host is not ("api.opsgenie.com" or "api.eu.opsgenie.com") ||
            uri.AbsolutePath != "/v2/alerts"))
            return "Opsgenie URLs must be https://api.opsgenie.com/v2/alerts (or api.eu.opsgenie.com).";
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

        var payload = BuildPayload(channel, message);
        using var request = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json"),
        };
        if (channel.Kind == "opsgenie")
            request.Headers.Add("Authorization", $"GenieKey {channel.Secret}");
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

    /// <summary>Vendor payload for one channel kind; separated for tests.</summary>
    public static string BuildPayload(OrgAlertChannel channel, AlertMessage message)
    {
        var text = TelegramAlertChannel.Format(message with { ReplyOptions = [] });
        if (channel.Kind is "pagerduty" or "opsgenie" && string.IsNullOrEmpty(channel.Secret))
            throw new InvalidOperationException(channel.Kind == "pagerduty"
                ? "PagerDuty channel has no routing key." : "Opsgenie channel has no API key.");
        return channel.Kind switch
        {
            "slack" => JsonSerializer.Serialize(new { text }),
            "discord" => JsonSerializer.Serialize(new { content = text.Length > 1900 ? text[..1900] : text }),
            "googlechat" => JsonSerializer.Serialize(new { text }),
            // Teams: Adaptive Card in the message/attachments wrapper that
            // both legacy connectors and Workflows webhooks accept.
            "teams" => JsonSerializer.Serialize(new
            {
                type = "message",
                attachments = new[]
                {
                    new
                    {
                        contentType = "application/vnd.microsoft.card.adaptive",
                        content = new
                        {
                            type = "AdaptiveCard",
                            version = "1.2",
                            body = new object[]
                            {
                                new { type = "TextBlock", text = message.Title, weight = "Bolder", size = "Medium", wrap = true },
                                new { type = "TextBlock", text = message.Body, wrap = true },
                                new { type = "TextBlock", text = $"Severity: {message.Severity}", wrap = true, isSubtle = true },
                            },
                        },
                    },
                },
            }),
            // PagerDuty Events API v2; dedup_key groups repeats per incident.
            "pagerduty" => JsonSerializer.Serialize(new
            {
                routing_key = channel.Secret,
                event_action = "trigger",
                dedup_key = message.IncidentId == Guid.Empty ? null : $"kella-{message.IncidentId:N}",
                payload = new
                {
                    summary = message.Title.Length > 1024 ? message.Title[..1024] : message.Title,
                    source = "Kella",
                    severity = message.Severity switch
                    {
                        Severity.Down or Severity.Critical => "critical",
                        Severity.Warning => "warning",
                        _ => "info",
                    },
                    custom_details = new { body = message.Body, incidentNumber = message.IncidentNumber },
                },
            }),
            // Opsgenie Alerts API v2; alias dedupes repeats per incident.
            "opsgenie" => JsonSerializer.Serialize(new
            {
                message = message.Title.Length > 130 ? message.Title[..130] : message.Title,
                alias = message.IncidentId == Guid.Empty ? null : $"kella-{message.IncidentId:N}",
                description = message.Body,
                priority = message.Severity switch
                {
                    Severity.Down => "P1",
                    Severity.Critical => "P2",
                    Severity.Warning => "P3",
                    _ => "P5",
                },
                source = "Kella",
            }),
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
    }
}
