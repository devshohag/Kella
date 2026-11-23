using System.Globalization;
using System.Net.Mail;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Kella.Core.Events;

/// <summary>Provider-neutral, metadata-only mail filter contract version 1.</summary>
public static partial class MailFilterEvents
{
    public static bool Supports(string type) => type is EventTypes.MailFilterHealth or EventTypes.MailFilterVerdict;
    public static bool Key(string? value) => value is not null && Identity().IsMatch(value);
    public static bool Mailbox(string? value) => value is { Length: > 2 and <= 254 } &&
        !value.Any(char.IsControl) && MailAddress.TryCreate(value, out var parsed) && parsed.Address == value;
    public static bool Number(string? value, out double result) =>
        double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out result) && double.IsFinite(result);

    public static bool Valid(string type, IReadOnlyDictionary<string, string>? attrs)
    {
        if (attrs is null || attrs.Values.Any(v => v is null || v.Length > 4096 || v.Any(char.IsControl)) ||
            attrs.GetValueOrDefault("schema") != "1" || !Key(attrs.GetValueOrDefault("adapter"))) return false;
        if (type == EventTypes.MailFilterHealth)
            return attrs.Keys.All(k => k is "schema" or "adapter" or "status" or "capabilities" or "policyVersion" or "spamThreshold" or "rejectThreshold") &&
                attrs.GetValueOrDefault("status") is "available" or "unavailable" or "degraded" &&
                (attrs.GetValueOrDefault("capabilities") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries)
                    .All(c => c is "verdicts" or "quarantine" or "release" or "policy" or "attachments" or "urls" or "bayes") &&
                (attrs.GetValueOrDefault("policyVersion") is null ||
                    Key(attrs.GetValueOrDefault("policyVersion")) && ValidThresholds(attrs));
        return type == EventTypes.MailFilterVerdict &&
            attrs.Keys.All(k => k is "schema" or "adapter" or "messageId" or "recipient" or "sender" or "subject" or
                "direction" or "verdict" or "category" or "score" or "reasons" or "revision" or "state") &&
            Key(attrs.GetValueOrDefault("messageId")) && Key(attrs.GetValueOrDefault("revision")) &&
            Mailbox(attrs.GetValueOrDefault("recipient")) &&
            (attrs.GetValueOrDefault("sender") is null or "" || Mailbox(attrs.GetValueOrDefault("sender"))) &&
            (attrs.GetValueOrDefault("subject")?.Length ?? 0) <= 200 &&
            attrs.GetValueOrDefault("direction") is "incoming" or "outgoing" &&
            attrs.GetValueOrDefault("verdict") is "delivered" or "spam" or "quarantined" or "rejected" &&
            attrs.GetValueOrDefault("category") is "clean" or "spam" or "phishing" or "malware" &&
            attrs.GetValueOrDefault("state") is "held" or "released" or "deleted" or "none" &&
            (attrs.GetValueOrDefault("state") != "held" || attrs.GetValueOrDefault("verdict") == "quarantined") &&
            Number(attrs.GetValueOrDefault("score"), out var score) && score is >= -1000 and <= 1000 &&
            ValidReasons(attrs.GetValueOrDefault("reasons"));
    }

    public static bool ValidThresholds(IReadOnlyDictionary<string, string> attrs) =>
        Number(attrs.GetValueOrDefault("spamThreshold"), out var spam) && spam is >= 0 and <= 100 &&
        Number(attrs.GetValueOrDefault("rejectThreshold"), out var reject) && reject > spam && reject <= 100;

    private static bool ValidReasons(string? value)
    {
        try
        {
            using var json = JsonDocument.Parse(value ?? "");
            return json.RootElement.ValueKind == JsonValueKind.Array && json.RootElement.GetArrayLength() <= 20 &&
                json.RootElement.EnumerateArray().All(r => r.ValueKind == JsonValueKind.Object &&
                    r.EnumerateObject().All(p => p.Name is "code" or "score" or "description") &&
                    r.TryGetProperty("code", out var code) && code.ValueKind == JsonValueKind.String && Key(code.GetString()) &&
                    r.TryGetProperty("score", out var score) && score.TryGetDouble(out var n) && double.IsFinite(n) && n is >= -1000 and <= 1000 &&
                    r.TryGetProperty("description", out var description) && description.ValueKind == JsonValueKind.String &&
                    description.GetString() is { Length: <= 160 } text && !text.Any(char.IsControl));
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException) { return false; }
    }

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Identity();
}
