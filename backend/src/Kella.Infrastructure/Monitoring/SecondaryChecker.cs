using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kella.Core.Domain;
using Microsoft.Extensions.Configuration;

namespace Kella.Infrastructure.Monitoring;

/// <summary>
/// Optional second-location confirmation for monitor-down incidents. The
/// operator runs a tiny checker (deploy/secondary-checker.py) in another
/// region and configures its URL + shared secret
/// (<c>Kella:Monitoring:SecondaryChecker:Url/Secret/Name</c>). The URL comes
/// only from operator configuration — never from user input — so this cannot
/// be turned into an SSRF oracle by a customer. Requests are HMAC-SHA256
/// signed over <c>timestamp + "." + body</c>; stale timestamps are refused by
/// the checker. When unconfigured, checks run from a single location and the
/// UI/docs must say so.
/// </summary>
public sealed class SecondaryChecker(IConfiguration? configuration, HttpClient? http = null)
{
    private readonly HttpClient _http = http ?? new HttpClient(
        new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(15) };

    public string? Url => configuration?["Kella:Monitoring:SecondaryChecker:Url"];
    public string? Secret => configuration?["Kella:Monitoring:SecondaryChecker:Secret"];
    public string Name => configuration?["Kella:Monitoring:SecondaryChecker:Name"] ?? "second location";

    public bool Configured => ValidUrl(Url) && Secret is { Length: >= 16 };

    public static bool ValidUrl(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.UserInfo.Length == 0 &&
        (uri.Scheme == Uri.UriSchemeHttps ||
         (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback));

    public static string Sign(string secret, string timestamp, string body) =>
        Convert.ToHexString(HMACSHA256.HashData(
            Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes($"{timestamp}.{body}")))
            .ToLowerInvariant();

    /// <summary>Returns the second location's verdict, or null when inconclusive
    /// (unconfigured, unreachable, bad response) so the caller can fall back to
    /// the local confirmation instead of suppressing a real outage.</summary>
    public async Task<MonitorCheckResult?> CheckAsync(UptimeMonitor monitor, CancellationToken ct)
    {
        if (!Configured) return null;
        var body = JsonSerializer.Serialize(new
        {
            kind = monitor.Kind.ToString().ToLowerInvariant(),
            target = monitor.Target,
            port = monitor.Port,
            keyword = monitor.Keyword,
            keywordMustContain = monitor.KeywordMustContain,
            responseTimeThresholdMs = monitor.ResponseTimeThresholdMs,
        });
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        using var request = new HttpRequestMessage(HttpMethod.Post, Url)
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
        request.Headers.Add("X-Kella-Timestamp", timestamp);
        request.Headers.Add("X-Kella-Signature", Sign(Secret!, timestamp, body));
        try
        {
            using var response = await _http.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode) return null;
            var json = await response.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (!root.TryGetProperty("ok", out var ok) ||
                ok.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) return null;
            int? latency = root.TryGetProperty("latencyMs", out var l) && l.TryGetInt32(out var lv) ? lv : null;
            int? status = root.TryGetProperty("statusCode", out var s) && s.TryGetInt32(out var sv) ? sv : null;
            var error = root.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.String
                ? e.GetString() : null;
            return new MonitorCheckResult(ok.GetBoolean(), latency, status,
                ok.GetBoolean() ? null : error ?? "Second location check failed.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return null;
        }
    }
}
