using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;

namespace Kella.Infrastructure.Pipeline;

public enum DnsblStatus { NotListed, Listed, Unknown }

/// <summary>
/// Checks confirmed SMTP sending IPs every 15 minutes and opens an incident on a new DNSBL listing.
/// </summary>
public sealed class IpReputationService(
    IServiceScopeFactory scopes,
    IDnsResolver resolver,
    ILogger<IpReputationService> log) : BackgroundService
{
    private static readonly string[] DnsblZones =
    [
        "zen.spamhaus.org",
        "bl.spamcop.net"
    ];

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await CheckReputationAsync(ct);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogError(ex, "DNSBL IP reputation check loop encountered an error");
            }

            try
            {
                await Task.Delay(TimeSpan.FromMinutes(15), ct);
            }
            catch (OperationCanceledException) { break; }
        }
    }

    public async Task CheckReputationAsync(CancellationToken ct = default)
    {
        using var discovery = scopes.CreateScope();
        var db = discovery.ServiceProvider.GetRequiredService<KellaDbContext>();
        var organizations = await db.Organizations.Where(o => o.DisabledAt == null).Select(o => o.Id).ToListAsync(ct);
        foreach (var organizationId in organizations)
            await CheckOrganizationAsync(organizationId, ct);
    }

    private async Task CheckOrganizationAsync(Guid organizationId, CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();

        var settings = await db.Organizations.Where(o => o.Id == organizationId && o.DisabledAt == null)
            .Select(o => o.Settings).SingleOrDefaultAsync(ct);
        if (settings is null) return;
        var servers = await db.Servers.Where(s => s.Status != ServerStatus.Disabled)
            .OrderBy(s => s.Id).Select(s => s.Id).ToListAsync(ct);
        var targets = servers.Select(id => (OrganizationId: organizationId, ServerId: id,
                PublicIp: settings.GetValueOrDefault(MailSendingAddress.Key(id))))
            .Where(target => !string.IsNullOrEmpty(target.PublicIp)).DistinctBy(target => target.PublicIp);
        var now = DateTimeOffset.UtcNow;

        foreach (var target in targets)
        {
            if (!IPAddress.TryParse(target.PublicIp, out var ip) ||
                ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
                IPAddress.IsLoopback(ip))
            {
                continue;
            }

            var (status, returnCode, source) = await QueryDnsblAsync(ip, ct);
            if (status == DnsblStatus.Unknown)
            {
                log.LogWarning("DNSBL lookup for confirmed SMTP address {SendingIp} returned no reliable verdict", ip);
                continue;
            }

            var rep = await db.IpReputations
                .FirstOrDefaultAsync(r => r.OrganizationId == target.OrganizationId && r.Ip == target.PublicIp, ct);

            if (status == DnsblStatus.Listed)
            {
                if (rep == null)
                {
                    rep = new IpReputation
                    {
                        OrganizationId = target.OrganizationId,
                        ServerId = target.ServerId,
                        Ip = target.PublicIp!,
                        Listed = true,
                        ReturnCode = returnCode,
                        ListedSince = now,
                        LastChecked = now
                    };
                    db.IpReputations.Add(rep);

                    rep.IncidentId = (await OpenIncidentAsync(scope, db, target.OrganizationId, target.ServerId, target.PublicIp!, returnCode, source, now, ct)).Id;
                }
                else
                {
                    rep.LastChecked = now;
                    if (!rep.Listed)
                    {
                        // Transition not-listed -> listed
                        rep.Listed = true;
                        rep.ReturnCode = returnCode;
                        rep.ListedSince = now;

                        rep.IncidentId = (await OpenIncidentAsync(scope, db, target.OrganizationId, target.ServerId, target.PublicIp!, returnCode, source, now, ct)).Id;
                    }
                    else
                    {
                        rep.ReturnCode = returnCode;
                    }
                }
            }
            else // NotListed
            {
                if (rep == null)
                {
                    rep = new IpReputation
                    {
                        OrganizationId = target.OrganizationId,
                        ServerId = target.ServerId,
                        Ip = target.PublicIp!,
                        Listed = false,
                        ReturnCode = null,
                        ListedSince = null,
                        LastChecked = now
                    };
                    db.IpReputations.Add(rep);
                }
                else
                {
                    rep.LastChecked = now;
                    if (rep.Listed)
                    {
                        // Transition listed -> not-listed: resolve existing incident
                        rep.Listed = false;
                        rep.ReturnCode = null;
                        rep.ListedSince = null;

                        if (rep.IncidentId is Guid dnsblIncidentId)
                        {
                            var linkedIncident = await db.Incidents
                                .FirstOrDefaultAsync(i => i.Id == dnsblIncidentId &&
                                                          i.OrganizationId == target.OrganizationId, ct);

                            if (linkedIncident is { Status: IncidentStatus.Open or IncidentStatus.Contained })
                            {
                                linkedIncident.Status = IncidentStatus.Resolved;
                                linkedIncident.ResolvedAt = now;
                                linkedIncident.Summary = $"{linkedIncident.Summary} (Delisted from DNSBL at {now:u})";
                            }

                            rep.IncidentId = null;
                        }
                    }
                }
            }

            await db.SaveChangesAsync(ct);
        }
    }

    private async Task<Incident> OpenIncidentAsync(
        IServiceScope scope,
        KellaDbContext db,
        Guid organizationId,
        Guid serverId,
        string publicIp,
        string? returnCode,
        string? source,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var alertRouter = scope.ServiceProvider.GetRequiredService<IAlertRouter>();

        var inc = new Incident
        {
            OrganizationId = organizationId,
            ServerId = serverId,
            Type = "mail",
            Subtype = "mail.ip_reputation",
            Severity = Severity.Warning,
            Title = $"Sending IP {publicIp} listed on DNSBL",
            Summary = $"IP {publicIp} returned {returnCode} on {source}. Outbound delivery may be affected.",
            OpenedAt = now
        };

        db.Incidents.Add(inc);
        await IncidentNumberAllocator.SaveIncidentWithRetryAsync(db, inc, ct);

        db.Findings.Add(new Finding
        {
            OrganizationId = organizationId,
            ServerId = serverId,
            RuleCode = "mail.ip_reputation",
            Severity = Severity.Warning,
            Title = $"DNSBL Blacklisted: {publicIp}",
            Summary = $"Listed on DNSBL with return code {returnCode}. First detected at {now:u}.",
            Evidence = new()
            {
                ["ip"] = publicIp,
                ["returnCode"] = returnCode ?? "",
                ["source"] = source ?? "",
                ["listedSince"] = now.ToString("O")
            },
            FirstSeen = now,
            LastSeen = now,
            IncidentId = inc.Id
        });

        await db.SaveChangesAsync(ct);

        try
        {
            await alertRouter.RouteAsync(inc, ct);
        }
        catch (Exception ex)
        {
            log.LogError(ex, "Failed to route alert for DNSBL incident {IncidentId} for IP {Ip}", inc.Id, publicIp);
        }

        return inc;
    }

    public async Task<(DnsblStatus Status, string? ReturnCode)> CheckDnsblAsync(
        IPAddress ip, CancellationToken ct = default)
    {
        var result = await QueryDnsblAsync(ip, ct);
        return (result.Status, result.ReturnCode);
    }

    private async Task<(DnsblStatus Status, string? ReturnCode, string? Source)> QueryDnsblAsync(
        IPAddress ip, CancellationToken ct)
    {
        if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            return (DnsblStatus.Unknown, null, null);
        var bytes = ip.GetAddressBytes();
        var reversed = $"{bytes[3]}.{bytes[2]}.{bytes[1]}.{bytes[0]}";

        bool hasUnknown = false;
        foreach (var zone in DnsblZones)
        {
            var query = $"{reversed}.{zone}";
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            IPAddress[]? addrs;
            try
            {
                addrs = await resolver.ResolveAsync(query, timeout.Token);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                addrs = null;
            }
            if (addrs == null)
            {
                hasUnknown = true;
                continue;
            }

            foreach (var addr in addrs)
            {
                if (addr.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                var resBytes = addr.GetAddressBytes();
                // Check for resolver rate-limit/refusal: 127.255.255.x
                if (resBytes[0] == 127 && resBytes[1] == 255 && resBytes[2] == 255)
                {
                    log.LogWarning("DNSBL zone {Zone} refused query or rate-limited: returned {Code}", zone, addr);
                    hasUnknown = true;
                    continue;
                }

                // SPEC: treat only 127.0.0.2 - 127.0.0.11 as listed
                if (resBytes[0] == 127 && resBytes[1] == 0 && resBytes[2] == 0 && resBytes[3] >= 2 && resBytes[3] <= 11)
                {
                    return (DnsblStatus.Listed, addr.ToString(), zone);
                }
            }
        }

        if (hasUnknown)
            return (DnsblStatus.Unknown, null, null);

        return (DnsblStatus.NotListed, null, null);
    }
}
