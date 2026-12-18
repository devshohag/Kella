using System.Text.Json;
using System.Text.RegularExpressions;

namespace Kella.Core;

/// <summary>
/// CVE Watch matching (Lite): server key-package versions against the CISA
/// Known Exploited Vulnerabilities (KEV) catalog. KEV rarely carries exact
/// affected version ranges, so matches are labelled honestly:
/// <c>version</c> when the entry text mentions the installed major.minor,
/// otherwise <c>product</c> (the product is known-exploited; the installed
/// version may already be patched by the distro — check for updates).
/// Never claims an exact affected-range verdict the data does not support.
/// </summary>
public static partial class CveWatch
{
    public sealed record SoftwarePackage(string Name, string Version);
    public sealed record KevEntry(string CveId, string Vendor, string Product, string Name,
        DateOnly DateAdded, string Description, string RequiredAction, bool Ransomware);
    public sealed record Exposure(string CveId, string Package, string Version, string Confidence,
        string Title, DateOnly DateAdded, bool Ransomware, string RequiredAction);

    /// <summary>Canonical package key → words that identify it in KEV vendor/product text.</summary>
    private static readonly Dictionary<string, string[]> ProductWords = new()
    {
        ["openssh"] = ["openssh"],
        ["nginx"] = ["nginx"],
        ["apache"] = ["apache http server", "apache httpd"],
        ["php"] = ["php"],
        ["mysql"] = ["mysql", "mariadb"],
        ["postgresql"] = ["postgresql"],
        ["docker"] = ["docker"],
        ["openssl"] = ["openssl"],
        ["kernel"] = ["linux kernel"],
    };

    public static string DisplayName(string package) => package switch
    {
        "openssh" => "OpenSSH",
        "nginx" => "nginx",
        "apache" => "Apache HTTP Server",
        "php" => "PHP",
        "mysql" => "MySQL/MariaDB",
        "postgresql" => "PostgreSQL",
        "docker" => "Docker",
        "openssl" => "OpenSSL",
        "kernel" => "Linux kernel",
        _ => package,
    };

    public static IReadOnlyList<KevEntry> ParseKevCatalog(string json)
    {
        var entries = new List<KevEntry>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("vulnerabilities", out var list) ||
                list.ValueKind != JsonValueKind.Array)
                return entries;
            foreach (var item in list.EnumerateArray())
            {
                string Get(string key) =>
                    item.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String
                        ? v.GetString() ?? "" : "";
                var cve = Get("cveID");
                if (!cve.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)) continue;
                if (!DateOnly.TryParse(Get("dateAdded"), out var added)) continue;
                entries.Add(new KevEntry(
                    cve.ToUpperInvariant(), Get("vendorProject"), Get("product"),
                    Get("vulnerabilityName"), added, Get("shortDescription"),
                    Get("requiredAction"),
                    Get("knownRansomwareCampaignUse").Equals("Known", StringComparison.OrdinalIgnoreCase)));
            }
        }
        catch (JsonException) { return []; }
        return entries;
    }

    public static IReadOnlyList<SoftwarePackage> ParseSoftwareSnapshot(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return [];
            var result = new List<SoftwarePackage>();
            foreach (var item in doc.RootElement.EnumerateArray().Take(32))
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                var name = item.TryGetProperty("name", out var n) ? n.GetString() : null;
                var version = item.TryGetProperty("version", out var v) ? v.GetString() : null;
                if (name is { Length: > 0 and <= 32 } && version is { Length: > 0 and <= 64 } &&
                    ProductWords.ContainsKey(name))
                    result.Add(new SoftwarePackage(name, version));
            }
            return result;
        }
        catch (JsonException) { return []; }
    }

    /// <summary>
    /// Matches installed packages to KEV entries added within
    /// <paramref name="maxAgeDays"/> (older entries are almost always
    /// patched by distro updates; warning on all of them would flood).
    /// Newest first, capped per server.
    /// </summary>
    public static IReadOnlyList<Exposure> Match(
        IReadOnlyList<SoftwarePackage> packages, IReadOnlyList<KevEntry> catalog,
        DateOnly today, int maxAgeDays = 730, int cap = 10)
    {
        var cutoff = today.AddDays(-Math.Clamp(maxAgeDays, 30, 3650));
        var exposures = new List<Exposure>();
        foreach (var package in packages)
        {
            if (!ProductWords.TryGetValue(package.Name, out var words)) continue;
            foreach (var entry in catalog)
            {
                if (entry.DateAdded < cutoff) continue;
                var haystack = $"{entry.Vendor} {entry.Product}".ToLowerInvariant();
                if (!words.Any(w => haystack.Contains(w, StringComparison.Ordinal))) continue;
                var confidence = VersionMentioned(package.Version, $"{entry.Name} {entry.Description}")
                    ? "version" : "product";
                exposures.Add(new Exposure(entry.CveId, package.Name, package.Version, confidence,
                    entry.Name, entry.DateAdded, entry.Ransomware, entry.RequiredAction));
            }
        }
        return exposures
            .GroupBy(e => e.CveId).Select(g => g.First())
            .OrderByDescending(e => e.Confidence == "version")
            .ThenByDescending(e => e.DateAdded)
            .Take(Math.Clamp(cap, 1, 50))
            .ToList();
    }

    /// <summary>True when the entry text mentions the installed major.minor (e.g. 9.6, 1.24).</summary>
    public static bool VersionMentioned(string installedVersion, string text)
    {
        var match = MajorMinorRegex().Match(installedVersion);
        if (!match.Success) return false;
        var majorMinor = match.Value;
        return Regex.IsMatch(text, $@"(?<![\d.]){Regex.Escape(majorMinor)}(?![\d])",
            RegexOptions.IgnoreCase);
    }

    [GeneratedRegex(@"^\d+\.\d+")]
    private static partial Regex MajorMinorRegex();
}
