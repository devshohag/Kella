using System.Text.Json;

namespace Kella.Infrastructure.Monitoring;

/// <summary>One monitor offered by an import source, before plan/dedupe checks.</summary>
public sealed record ImportCandidate(
    string Name, string Kind, string? Target, int? Port, int IntervalSec,
    string? Keyword, bool KeywordMustContain, bool Supported, string? Reason);

/// <summary>
/// Parses UptimeRobot monitors for import. Sources: the UptimeRobot API v2
/// getMonitors payload (fetched with the user's read-only key, never stored),
/// a pasted JSON payload/array, or simple CSV (name,url[,intervalSec]).
/// UptimeRobot types: 1 HTTP, 2 keyword, 3 ping, 4 port, 5 heartbeat.
/// Ping has no Kella equivalent and is reported unsupported, never faked.
/// </summary>
public static class MonitorImport
{
    public const int MaxCandidates = 500;

    public static List<ImportCandidate> ParseUptimeRobotJson(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var monitors = root.ValueKind == JsonValueKind.Array ? root
            : root.TryGetProperty("monitors", out var m) ? m : default;
        if (monitors.ValueKind != JsonValueKind.Array)
            throw new FormatException("No monitors array found. Paste the UptimeRobot getMonitors JSON or a JSON array.");
        var result = new List<ImportCandidate>();
        foreach (var item in monitors.EnumerateArray().Take(MaxCandidates))
        {
            var name = Str(item, "friendly_name") ?? Str(item, "name") ?? "Imported monitor";
            var url = Str(item, "url") ?? Str(item, "target");
            var type = Int(item, "type") ?? 1;
            var interval = Int(item, "interval") ?? Int(item, "intervalSec") ?? 300;
            var port = Int(item, "port");
            var keyword = Str(item, "keyword_value") ?? Str(item, "keyword");
            // keyword_type: 1 = exists (must contain), 2 = not exists.
            var mustContain = (Int(item, "keyword_type") ?? 1) != 2;
            result.Add(type switch
            {
                1 or 2 => new(name, "http", url, null, interval,
                    type == 2 ? keyword : null, mustContain, url is not null,
                    url is null ? "Missing URL." : null),
                4 => new(name, "tcp", HostOf(url), port ?? 443, interval, null, true,
                    HostOf(url) is not null, HostOf(url) is null ? "Missing host." : null),
                5 => new(name, "heartbeat", null, null, interval, null, true, true, null),
                3 => new(name, "ping", url, null, interval, null, true, false,
                    "Ping monitors are not supported; import as TCP port or HTTP instead."),
                _ => new(name, "unknown", url, null, interval, null, true, false,
                    $"UptimeRobot type {type} is not supported."),
            });
        }
        return result;
    }

    public static List<ImportCandidate> ParseCsv(string csv)
    {
        var result = new List<ImportCandidate>();
        foreach (var parts in CsvRows(csv).Take(MaxCandidates + 1))
        {
            if (parts.Length < 2) continue;
            if (parts[0].Equals("name", StringComparison.OrdinalIgnoreCase) &&
                parts[1].Contains("url", StringComparison.OrdinalIgnoreCase)) continue; // header
            var interval = parts.Length > 2 && int.TryParse(parts[2], out var sec) ? sec : 300;
            result.Add(new(parts[0], "http", parts[1], null, interval, null, true, true, null));
        }
        if (result.Count == 0)
            throw new FormatException("No rows found. CSV format: name,url[,intervalSec] — one monitor per line.");
        return result.Take(MaxCandidates).ToList();
    }

    /// <summary>RFC 4180 rows: quoted fields may contain commas, quotes ("") and newlines.</summary>
    public static IEnumerable<string[]> CsvRows(string csv)
    {
        var row = new List<string>();
        var field = new System.Text.StringBuilder();
        var quoted = false;
        for (var i = 0; i < csv.Length; i++)
        {
            var c = csv[i];
            if (quoted)
            {
                if (c == '"' && i + 1 < csv.Length && csv[i + 1] == '"') { field.Append('"'); i++; }
                else if (c == '"') quoted = false;
                else field.Append(c);
            }
            else if (c == '"' && field.Length == 0) quoted = true;
            else if (c == ',') { row.Add(field.ToString().Trim()); field.Clear(); }
            else if (c is '\n' or '\r')
            {
                if (c == '\r' && i + 1 < csv.Length && csv[i + 1] == '\n') i++;
                row.Add(field.ToString().Trim()); field.Clear();
                if (row.Any(f => f.Length > 0)) yield return row.ToArray();
                row.Clear();
            }
            else field.Append(c);
        }
        row.Add(field.ToString().Trim());
        if (row.Any(f => f.Length > 0)) yield return row.ToArray();
    }

    /// <summary>
    /// Fetches ALL UptimeRobot monitors with the user's read-only key (used
    /// once, never stored). getMonitors pages at 50 by default, so loop with
    /// offset/limit until a short page or the reported total — an agency
    /// with 120 monitors must not silently import only the first 50.
    /// Returns one merged getMonitors-shaped JSON payload.
    /// </summary>
    public static async Task<string> FetchUptimeRobotAsync(
        string apiKey, HttpClient http, CancellationToken ct)
    {
        const int pageSize = 50;
        var monitors = new List<JsonElement>();
        for (var offset = 0; offset < MaxCandidates; offset += pageSize)
        {
            using var content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["api_key"] = apiKey, ["format"] = "json", ["logs"] = "0",
                ["offset"] = offset.ToString(), ["limit"] = pageSize.ToString(),
            });
            using var response = await http.PostAsync(
                "https://api.uptimerobot.com/v2/getMonitors", content, ct);
            var body = await response.Content.ReadAsStringAsync(ct);
            if (!response.IsSuccessStatusCode)
                throw new HttpRequestException("UptimeRobot rejected the request.");
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.TryGetProperty("stat", out var stat) &&
                stat.ValueKind == JsonValueKind.String && stat.GetString() != "ok")
                throw new HttpRequestException("UptimeRobot rejected the request.");
            if (!root.TryGetProperty("monitors", out var page) ||
                page.ValueKind != JsonValueKind.Array)
                throw new HttpRequestException("UptimeRobot returned no monitors.");
            var count = page.GetArrayLength();
            foreach (var item in page.EnumerateArray()) monitors.Add(item.Clone());
            var total = root.TryGetProperty("pagination", out var pg) &&
                        pg.TryGetProperty("total", out var tot) && tot.TryGetInt32(out var n)
                ? n : int.MaxValue;
            if (count < pageSize || monitors.Count >= total) break;
        }
        return JsonSerializer.Serialize(new { stat = "ok", monitors });
    }

    public static List<ImportCandidate> Parse(string payload)
    {
        var trimmed = payload.Trim();
        return trimmed.StartsWith('{') || trimmed.StartsWith('[')
            ? ParseUptimeRobotJson(trimmed)
            : ParseCsv(trimmed);
    }

    private static string? HostOf(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return null;
        return Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host : url.Trim();
    }

    private static string? Str(JsonElement item, string name) =>
        item.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String &&
        !string.IsNullOrWhiteSpace(v.GetString()) ? v.GetString()!.Trim() : null;

    private static int? Int(JsonElement item, string name) =>
        item.TryGetProperty(name, out var v) && v.TryGetInt32(out var n) ? n : null;
}
