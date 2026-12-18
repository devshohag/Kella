using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

/// <summary>
/// IP blacklist (DNSBL) status for the organization's server IPs (Lite step
/// L5). Reuses the Phase 3 reputation checks/history; in Lite the worker
/// checks server public IPs, in Full the confirmed SMTP sending IPs.
/// </summary>
public static class BlacklistEndpoints
{
    public static void MapBlacklistEndpoints(this WebApplication app, bool requireAuth)
    {
        var g = app.MapGroup("/api/blacklist").AddEndpointFilter<RequireOrgFilter>();
        if (requireAuth) g.RequireAuthorization();

        g.MapGet("/", async (KellaDbContext db, CancellationToken ct) =>
        {
            var reputations = await db.IpReputations.AsNoTracking()
                .OrderBy(r => r.Ip).ToListAsync(ct);
            var checks = await db.IpReputationChecks.AsNoTracking()
                .OrderByDescending(c => c.LastSeenAt).Take(2000).ToListAsync(ct);
            // Latest verdict per (IP, source) for the "x/y listed" score. The
            // denominator is the sources we actually recorded a verdict from
            // (36 public DNSBL zones + Spamhaus; Spamhaus needs a DQS key,
            // otherwise it reports not-configured and is never counted clean).
            var latestByIp = checks
                .GroupBy(c => c.Ip)
                .ToDictionary(g => g.Key, g => g
                    .GroupBy(c => c.Source)
                    .Select(s => s.OrderByDescending(c => c.LastSeenAt).First())
                    .OrderBy(c => c.Source).ToList());
            var servers = await db.Servers.AsNoTracking()
                .Select(s => new { s.Id, s.Name, s.PublicIp }).ToListAsync(ct);
            return Results.Ok(new
            {
                servers = servers.Select(s => new { id = s.Id, name = s.Name, ip = s.PublicIp }),
                reputations = reputations.Select(r =>
                {
                    var sources = latestByIp.GetValueOrDefault(r.Ip) ?? [];
                    return new
                    {
                        ip = r.Ip, listed = r.Listed, returnCode = r.ReturnCode,
                        listedSince = r.ListedSince, lastChecked = r.LastChecked,
                        listedCount = sources.Count(s => s.Status == "listed"),
                        sourceCount = sources.Count,
                        sources = sources.Select(s => new
                        {
                            source = s.Source, status = s.Status,
                            returnCode = s.ReturnCode, lastSeenAt = s.LastSeenAt,
                        }),
                    };
                }),
                history = checks.Select(c => new
                {
                    ip = c.Ip, source = c.Source, status = c.Status, returnCode = c.ReturnCode,
                    firstSeenAt = c.FirstSeenAt, lastSeenAt = c.LastSeenAt,
                }),
            });
        });

        g.MapGroup("").AddEndpointFilter<ResponderFilter>().MapPost("/check",
            async (OrgContext org, IpReputationService reputation, CancellationToken ct) =>
            {
                await reputation.CheckOrganizationAsync(org.OrganizationId!.Value, ct);
                return Results.Ok(new { ok = true });
            });
    }
}
