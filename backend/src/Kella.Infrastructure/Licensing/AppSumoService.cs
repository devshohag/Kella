using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;

namespace Kella.Infrastructure.Licensing;

/// <summary>AppSumo partner credentials, from configuration/environment only (Lite step L6/L7).</summary>
public sealed record AppSumoOptions(IConfiguration Config)
{
    public string ApiKey => Config["Kella:AppSumo:ApiKey"] ?? "";
    public string ClientId => Config["Kella:AppSumo:ClientId"] ?? "";
    public string ClientSecret => Config["Kella:AppSumo:ClientSecret"] ?? "";
    public string RedirectUri => Config["Kella:AppSumo:RedirectUri"] ?? "";
    public string BaseUrl => (Config["Kella:AppSumo:BaseUrl"] ?? "https://appsumo.com").TrimEnd('/');
    public bool WebhookConfigured => ApiKey.Length > 0;
    public bool OAuthConfigured => ClientId.Length > 0 && ClientSecret.Length > 0 && RedirectUri.Length > 0;
}

/// <summary>
/// AppSumo webhook signature: HMAC-SHA256 keyed with the Partner Portal API key
/// over the timestamp header and the raw body, hex-encoded. The lite plan notes
/// the exact join was not visible in the docs sample, so both "timestamp.body"
/// and "timestamp+body" are accepted; see docs/decisions/OPEN_QUESTIONS.md.
/// </summary>
public static class AppSumoSignature
{
    public static bool Verify(string apiKey, string? timestamp, string? signature, ReadOnlySpan<byte> body, DateTimeOffset now)
    {
        if (string.IsNullOrEmpty(apiKey) || string.IsNullOrWhiteSpace(timestamp) || string.IsNullOrWhiteSpace(signature))
            return false;
        if (!long.TryParse(timestamp, out var unix)) return false;
        var sentAt = DateTimeOffset.FromUnixTimeSeconds(unix);
        if (Math.Abs((now - sentAt).TotalMinutes) > 5) return false;
        var provided = signature.Trim().ToLowerInvariant();
        foreach (var separator in new[] { ".", "" })
        {
            var message = Encoding.UTF8.GetBytes(timestamp + separator).Concat(body.ToArray()).ToArray();
            var expected = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(apiKey), message)).ToLowerInvariant();
            if (CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(provided)))
                return true;
        }
        return false;
    }

    public static string Sign(string apiKey, string timestamp, ReadOnlySpan<byte> body)
    {
        var message = Encoding.UTF8.GetBytes(timestamp + ".").Concat(body.ToArray()).ToArray();
        return Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(apiKey), message)).ToLowerInvariant();
    }
}

public sealed record AppSumoWebhookResult(bool Ok, string? Event, bool Duplicate, string? Error);

/// <summary>
/// Applies AppSumo licensing events (Lite step L6). Idempotent on
/// (license_key, event, created_at); a refund deactivates into a 7-day
/// read-only grace, after which agent events are refused. Reactivation restores.
/// </summary>
public sealed class AppSumoLicenseService(KellaDbContext db, OrgContext org, PlanLimitService plans)
{
    public static readonly TimeSpan GracePeriod = TimeSpan.FromDays(7);
    private static readonly string[] KnownEvents = ["purchase", "activate", "upgrade", "downgrade", "deactivate", "migrate"];

    public async Task<AppSumoWebhookResult> ProcessAsync(string payloadJson, DateTimeOffset now, CancellationToken ct = default)
    {
        JsonDocument doc;
        try { doc = JsonDocument.Parse(payloadJson); }
        catch (JsonException) { return new(false, null, false, "invalid_json"); }
        using var _ = doc;
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object) return new(false, null, false, "invalid_payload");
        var eventName = GetString(root, "event")?.ToLowerInvariant();
        if (eventName is null || !KnownEvents.Contains(eventName)) return new(false, eventName, false, "unknown_event");
        if (!Guid.TryParse(GetString(root, "license_key"), out var licenseKey))
            return new(false, eventName, false, "invalid_license_key");
        var createdAt = GetTime(root, "created_at") ?? now;
        var eventTimestamp = GetTime(root, "event_timestamp") ?? now;

        if (await db.AppSumoEvents.AnyAsync(e => e.LicenseKey == licenseKey && e.Event == eventName && e.CreatedAt == createdAt, ct))
            return new(true, eventName, true, null);

        var license = await db.AppSumoLicenses.SingleOrDefaultAsync(l => l.LicenseKey == licenseKey, ct);
        if (license is null)
        {
            license = new AppSumoLicense { LicenseKey = licenseKey, CreatedAt = createdAt };
            db.AppSumoLicenses.Add(license);
        }
        if (root.TryGetProperty("tier", out var tierEl) && tierEl.TryGetInt32(out var tier) && tier is >= 1 and <= 3)
            license.Tier = tier;
        if (Guid.TryParse(GetString(root, "prev_license_key"), out var prev)) license.PrevLicenseKey = prev;
        if (Guid.TryParse(GetString(root, "parent_license_key"), out var parent)) license.ParentLicenseKey = parent;
        if (root.TryGetProperty("unit_quantity", out var units) && units.TryGetInt32(out var qty) && qty > 0)
            license.UnitQuantity = qty;

        switch (eventName)
        {
            case "purchase":
                if (license.Status != "active") license.Status = "inactive";
                break;
            case "activate":
            case "upgrade":
            case "downgrade":
                license.Status = "active";
                license.ActivatedAt ??= now;
                license.DeactivatedAt = null;
                break;
            case "deactivate":
                license.Status = "deactivated";
                license.DeactivatedAt = now;
                break;
            case "migrate":
                break;
        }
        license.LastEvent = eventName;
        license.LastEventAt = eventTimestamp;
        license.UpdatedAt = now;

        db.AppSumoEvents.Add(new AppSumoEvent
        {
            LicenseKey = licenseKey, Event = eventName, EventTimestamp = eventTimestamp,
            CreatedAt = createdAt, PayloadJson = payloadJson, ReceivedAt = now,
        });

        if (license.OrganizationId is Guid organizationId)
        {
            org.Set(organizationId);
            if (license.Status == "active") await ApplyPlanAsync(license, ct);
            db.AuditLog.Add(new AuditEntry
            {
                OrganizationId = organizationId, ActorType = "system", ActorId = "appsumo",
                Verb = $"appsumo.{eventName}", Target = $"license:{licenseKey}",
                DataJson = JsonSerializer.Serialize(new { tier = license.Tier, status = license.Status }),
            });
        }
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException ex) when (ex.InnerException is Npgsql.PostgresException { SqlState: "23505" })
        { return new(true, eventName, true, null); }
        return new(true, eventName, false, null);
    }

    /// <summary>Writes the license tier into plan_limits for its organization. Caller sets the org scope.</summary>
    public async Task ApplyPlanAsync(AppSumoLicense license, CancellationToken ct = default)
    {
        if (license.OrganizationId is not Guid organizationId) return;
        var defaults = plans.TierDefaults(organizationId, license.Tier);
        var stored = await db.PlanLimits.SingleOrDefaultAsync(p => p.OrganizationId == organizationId, ct);
        if (stored is null)
        {
            defaults.Source = "appsumo";
            db.PlanLimits.Add(defaults);
            return;
        }
        stored.Tier = defaults.Tier; stored.Servers = defaults.Servers; stored.Monitors = defaults.Monitors;
        stored.MonitorIntervalSec = defaults.MonitorIntervalSec; stored.RetentionDays = defaults.RetentionDays;
        stored.Members = defaults.Members; stored.WebGuard = defaults.WebGuard; stored.WhiteLabel = defaults.WhiteLabel;
        stored.Source = "appsumo"; stored.UpdatedAt = DateTimeOffset.UtcNow;
    }

    /// <summary>True when the org has a deactivated license (dashboard read-only, grace running or over).</summary>
    public async Task<AppSumoLicense?> DeactivatedLicenseAsync(Guid organizationId, CancellationToken ct = default) =>
        await db.AppSumoLicenses.AsNoTracking()
            .Where(l => l.OrganizationId == organizationId && l.Status == "deactivated")
            .OrderByDescending(l => l.DeactivatedAt).FirstOrDefaultAsync(ct);

    /// <summary>Agent events keep flowing during the 7-day grace, then stop.</summary>
    public async Task<bool> AcceptsAgentEventsAsync(Guid organizationId, DateTimeOffset now, CancellationToken ct = default)
    {
        var license = await DeactivatedLicenseAsync(organizationId, ct);
        return license is null || license.DeactivatedAt is null || license.DeactivatedAt + GracePeriod > now;
    }

    private static string? GetString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;

    private static DateTimeOffset? GetTime(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var el)) return null;
        if (el.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(el.GetString(), out var parsed)) return parsed;
        if (el.ValueKind == JsonValueKind.Number && el.TryGetInt64(out var unix)) return DateTimeOffset.FromUnixTimeSeconds(unix);
        return null;
    }
}
