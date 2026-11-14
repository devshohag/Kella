using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Kella.Core.Domain;
using Microsoft.Extensions.Configuration;

namespace Kella.Infrastructure.Pipeline;

/// <summary>Manages an existing dedicated rule for one exact site in a zone ruleset.</summary>
public sealed class CloudflareSiteWaf(HttpClient client)
{
    public sealed record Target(Guid OrganizationId, Guid AssetId, string Site, string ZoneId,
        string RulesetId, string RuleId, string Token, string Phase);

    public static Target? ConfiguredTarget(IConfiguration config, Asset asset, string mode)
    {
        if (mode is not ("challenge" or "rate-limit")) return null;
        var setup = config.GetSection($"Kella:Web:Cloudflare:{asset.OrganizationId:N}:{asset.Id:N}:{mode}");
        if (setup["Site"] != asset.Identifier || setup["Token"] is not { Length: > 0 } token) return null;
        return new Target(asset.OrganizationId, asset.Id, asset.Identifier, setup["ZoneId"] ?? "", setup["RulesetId"] ?? "",
            setup["RuleId"] ?? "", token, mode == "challenge" ? "http_request_firewall_custom" : "http_ratelimit");
    }

    public async Task<bool> ReadAsync(Target target, Asset asset, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        var (_, rule) = await ReadRuleAsync(target, asset, timeout.Token);
        return rule.GetProperty("enabled").GetBoolean();
    }

    public async Task SetAsync(Target target, Asset asset, bool enabled, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        ct = timeout.Token;
        var (endpoint, rule) = await ReadRuleAsync(target, asset, ct);
        if (rule.GetProperty("enabled").GetBoolean() == enabled) return;
        var update = new Dictionary<string, object>
        {
            ["enabled"] = enabled,
            ["action"] = rule.GetProperty("action").GetString()!,
            ["expression"] = rule.GetProperty("expression").GetString()!
        };
        foreach (var property in new[] { "description", "ref", "ratelimit", "action_parameters", "logging" })
            if (rule.TryGetProperty(property, out var value) && value.ValueKind != JsonValueKind.Null) update[property] = value;
        using var request = Request(target, HttpMethod.Patch, $"{endpoint}/rules/{target.RuleId}");
        request.Content = JsonContent.Create(update);
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        using var payload = await LoadAsync(response, ct);
        if (!payload.RootElement.GetProperty("success").GetBoolean() ||
            await ReadAsync(target, asset, ct) != enabled)
            throw new InvalidOperationException("Cloudflare did not confirm the requested rule state.");
    }

    private async Task<(string Endpoint, JsonElement Rule)> ReadRuleAsync(Target target, Asset asset, CancellationToken ct)
    {
        static bool ValidId(string value) => value.Length == 32 && value.All(char.IsAsciiHexDigit);
        if (asset.Kind != AssetKind.Site || asset.OrganizationId != target.OrganizationId || asset.Id != target.AssetId ||
            asset.Identifier != target.Site || Uri.CheckHostName(target.Site) != UriHostNameType.Dns ||
            target.Site.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '-')) ||
            !ValidId(target.ZoneId) || !ValidId(target.RulesetId) || !ValidId(target.RuleId) ||
            target.Phase is not ("http_request_firewall_custom" or "http_ratelimit") ||
            string.IsNullOrWhiteSpace(target.Token))
            throw new InvalidOperationException("Cloudflare target is unconfigured or outside the site scope.");
        var endpoint = $"zones/{target.ZoneId}/rulesets/{target.RulesetId}";
        using var request = Request(target, HttpMethod.Get, endpoint);
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        using var payload = await LoadAsync(response, ct);
        if (!payload.RootElement.GetProperty("success").GetBoolean())
            throw new InvalidOperationException("Cloudflare ruleset could not be verified.");
        var ruleset = payload.RootElement.GetProperty("result");
        if (ruleset.GetProperty("kind").GetString() != "zone" || ruleset.GetProperty("phase").GetString() != target.Phase)
            throw new InvalidOperationException("Cloudflare ruleset phase does not match the configured response.");
        var rule = ruleset.GetProperty("rules").EnumerateArray().SingleOrDefault(row => row.GetProperty("id").GetString() == target.RuleId);
        var expression = $"http.host eq \"{target.Site}\"";
        var action = target.Phase == "http_ratelimit" ? "block" : "managed_challenge";
        if (rule.ValueKind == JsonValueKind.Undefined ||
            (rule.GetProperty("expression").GetString() != expression && rule.GetProperty("expression").GetString() != $"({expression})") ||
            rule.GetProperty("action").GetString() != action ||
            (target.Phase == "http_ratelimit" && (!rule.TryGetProperty("ratelimit", out var limits) ||
                !limits.GetProperty("characteristics").EnumerateArray().Any(item => item.GetString() == "ip.src"))))
            throw new InvalidOperationException("Cloudflare rule does not match the exact configured site response.");
        return (endpoint, rule.Clone());
    }

    private static HttpRequestMessage Request(Target target, HttpMethod method, string path) =>
        new(method, new Uri($"https://api.cloudflare.com/client/v4/{path}"))
        {
            Headers = { Authorization = new AuthenticationHeaderValue("Bearer", target.Token) }
        };

    private static async Task<JsonDocument> LoadAsync(HttpResponseMessage response, CancellationToken ct)
    {
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        var buffer = new byte[512 * 1024 + 1];
        var count = await stream.ReadAtLeastAsync(buffer, buffer.Length, false, ct);
        if (count == buffer.Length) throw new InvalidOperationException("Cloudflare response exceeded the size limit.");
        return JsonDocument.Parse(buffer.AsMemory(0, count));
    }
}
