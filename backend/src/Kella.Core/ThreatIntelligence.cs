using System.Globalization;
using System.Net;

namespace Kella.Core;

public enum IndicatorKind { Ip, Domain, Sha256 }
public enum ReputationVerdict { Listed, NotListed, Unavailable }

public sealed record ThreatIndicator
{
    private ThreatIndicator(IndicatorKind kind, string value) => (Kind, Value) = (kind, value);

    public IndicatorKind Kind { get; }
    public string Value { get; }

    public static ThreatIndicator? Parse(IndicatorKind kind, string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > 254) return null;
        switch (kind)
        {
            case IndicatorKind.Ip:
                if (raw.Contains('%') || !IPAddress.TryParse(raw, out var ip)) return null;
                if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
                return new(kind, ip.ToString());
            case IndicatorKind.Domain:
                try
                {
                    var domain = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(raw.TrimEnd('.')).ToLowerInvariant();
                    return domain.Length <= 253 && domain.Contains('.') &&
                        Uri.CheckHostName(domain) == UriHostNameType.Dns ? new(kind, domain) : null;
                }
                catch (ArgumentException) { return null; }
            case IndicatorKind.Sha256:
                return raw.Length == 64 && raw.All(Uri.IsHexDigit) ? new(kind, raw.ToLowerInvariant()) : null;
            default:
                return null;
        }
    }
}

public sealed record ThreatReputation(string Source, ReputationVerdict Verdict, DateTimeOffset CheckedAt,
    int? Confidence, DateTimeOffset ExpiresAt);

public interface IThreatFeed
{
    string Source { get; }
    Task<ThreatReputation> LookupAsync(ThreatIndicator indicator, CancellationToken ct);
}
