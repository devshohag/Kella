using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;

namespace Kella.Infrastructure;

public sealed record PlanLimitCheck(bool Allowed, string Resource, int Limit, int Current)
{
    public string Message =>
        $"Plan limit reached: {Current} of {Limit} {Resource} used. Upgrade your plan to add more.";
}

/// <summary>
/// Lite plan limits (step L2). Enforcement blocks new additions only; existing
/// servers, monitors and members keep working when a limit is reached.
/// Full edition has no plan row and is never limited here.
/// </summary>
public sealed class PlanLimitService(KellaDbContext db, IConfiguration config)
{
    public bool IsLite => string.Equals(config["Kella:Edition"], "Lite", StringComparison.OrdinalIgnoreCase);

    /// <summary>Tier defaults from lite/KELLA-LITE-APPSUMO.md §3, overridable per tier in config.</summary>
    public PlanLimits TierDefaults(Guid organizationId, int tier)
    {
        var (servers, monitors, interval, retention, members, webGuard, whiteLabel) = tier switch
        {
            3 => (25, 200, 60, 180, 25, true, true),
            2 => (10, 75, 60, 90, 5, true, false),
            _ => (3, 30, 60, 30, 2, false, false),
        };
        int Cfg(string name, int fallback) =>
            config.GetValue($"Kella:Lite:Tiers:{tier}:{name}", fallback);
        return new PlanLimits
        {
            OrganizationId = organizationId,
            Tier = tier,
            Servers = Cfg("Servers", servers),
            Monitors = Cfg("Monitors", monitors),
            MonitorIntervalSec = Cfg("MonitorIntervalSec", interval),
            RetentionDays = Cfg("RetentionDays", retention),
            Members = Cfg("Members", members),
            WebGuard = config.GetValue($"Kella:Lite:Tiers:{tier}:WebGuard", webGuard),
            WhiteLabel = config.GetValue($"Kella:Lite:Tiers:{tier}:WhiteLabel", whiteLabel),
        };
    }

    /// <summary>The stored plan, or Tier 1 defaults in Lite before licensing assigns one. Null in Full.</summary>
    public async Task<PlanLimits?> GetAsync(Guid organizationId, CancellationToken ct = default)
    {
        var stored = await db.PlanLimits.AsNoTracking()
            .FirstOrDefaultAsync(p => p.OrganizationId == organizationId, ct);
        if (stored is not null) return stored;
        return IsLite ? TierDefaults(organizationId, 1) : null;
    }

    public async Task<PlanLimitCheck> CheckServerAsync(Guid organizationId, CancellationToken ct = default)
    {
        var plan = await GetAsync(organizationId, ct);
        var current = await db.Servers.CountAsync(s => s.Status != ServerStatus.Disabled, ct);
        return Check("servers", plan?.Servers, current);
    }

    public async Task<PlanLimitCheck> CheckMemberAsync(Guid organizationId, CancellationToken ct = default)
    {
        var plan = await GetAsync(organizationId, ct);
        var current = await db.Users.CountAsync(ct);
        return Check("members", plan?.Members, current);
    }

    /// <summary>Monitors arrive in step L4; the check is ready for its create endpoint.</summary>
    public async Task<PlanLimitCheck> CheckMonitorAsync(Guid organizationId, int currentMonitors, CancellationToken ct = default)
    {
        var plan = await GetAsync(organizationId, ct);
        return Check("monitors", plan?.Monitors, currentMonitors);
    }

    private static PlanLimitCheck Check(string resource, int? limit, int current) =>
        new(limit is null || current < limit.Value, resource, limit ?? int.MaxValue, current);
}
