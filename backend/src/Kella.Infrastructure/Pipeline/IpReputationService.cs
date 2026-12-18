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

/// <summary>One DNSBL source's answer for one address.</summary>
public sealed record DnsblSourceResult(string Source, string Status, string? ReturnCode)
{
    public const string Listed = "listed";
    public const string NotListed = "not-listed";
    public const string Refused = "refused";
    public const string Error = "error";
    public const string NotConfigured = "not-configured";
}

/// <summary>
/// Checks confirmed SMTP sending IPs every 15 minutes and opens an incident on a new DNSBL listing.
/// Spamhaus is queried only through a Data Query Service key (<c>Kella:Mail:SpamhausDqsKey</c>):
/// its public mirrors refuse queries from shared and cloud resolvers and are free only for
/// non-commercial use. Without a key Spamhaus is reported as not configured, never as clean.
/// The other zones in <see cref="PublicZones"/> publish free DNS query access for
/// low-volume monitoring use (checked against operator pages / public RBL
/// listings, 2026-12-18); a few (Barracuda, SORBS, Mailspike) may refuse or
/// rate-limit unregistered resolvers, which is reported per source as
/// refused/error, never as clean. Zone terms can change: re-verify before
/// raising query volume, and keep the 15-minute cadence per IP.
/// </summary>
public sealed class IpReputationService(
    IServiceScopeFactory scopes,
    IDnsResolver resolver,
    ILogger<IpReputationService> log,
    Microsoft.Extensions.Configuration.IConfiguration? configuration = null) : BackgroundService
{
    public const string SpamhausSource = "zen.spamhaus.org";
    public const string SpamCopSource = "bl.spamcop.net";

    /// <summary>
    /// Public IPv4 DNSBL zones queried for every checked IP, in addition to
    /// Spamhaus (key-gated, above). UCEPROTECT levels 2/3 escalate to whole
    /// subnets/ASNs and can flag innocent neighbours; they are reported as
    /// their own sources so the score shows exactly which level listed.
    /// </summary>
    public static readonly string[] PublicZones =
    [
        SpamCopSource,
        "b.barracudacentral.org",
        "dnsbl-1.uceprotect.net",
        "dnsbl-2.uceprotect.net",
        "dnsbl-3.uceprotect.net",
        "psbl.surriel.com",
        "db.wpbl.info",
        "dnsbl.sorbs.net",
        "spam.dnsbl.sorbs.net",
        "all.spamrats.com",
        "bl.mailspike.net",
        "dnsbl.dronebl.org",
        "bl.blocklist.de",
        "dnsbl.justspam.org",
        "ix.dnsbl.manitu.net",
        "truncate.gbudb.net",
        "all.s5h.net",
        "dnsbl.spfbl.net",
        "dnsbl.tornevall.org",
        "dnsbl.zapbl.net",
        "black.junkemailfilter.com",
        "bl.suomispam.net",
        "spamrbl.imp.ch",
        "dnsrbl.swinog.ch",
        "rbl.interserver.net",
        "ips.backscatterer.org",
        "0spam.fusionzero.com",
        "bl.drmx.org",
        "bl.nosolicitado.org",
        "bl.scientificspam.net",
        "dnsbl.kempt.net",
        "bl.spameatingmonkey.net",
        "spam.dnsbl.anonmails.de",
        "spam.pedantic.org",
        "rbl.abuse.ro",
        "dnsbl.net.ua",
    ];
    private readonly string? _dqsKey = ValidDqsKey(configuration?["Kella:Mail:SpamhausDqsKey"]);

    private static string? ValidDqsKey(string? key) =>
        !string.IsNullOrWhiteSpace(key) && key.Trim().All(c => char.IsAsciiLetterOrDigit(c)) && key.Trim().Length is >= 16 and <= 64
            ? key.Trim().ToLowerInvariant() : null;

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

    public async Task CheckOrganizationAsync(Guid organizationId, CancellationToken ct = default)
    {
        using var scope = scopes.CreateScope();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();

        var settings = await db.Organizations.Where(o => o.Id == organizationId && o.DisabledAt == null)
            .Select(o => o.Settings).SingleOrDefaultAsync(ct);
        if (settings is null) return;
        var servers = await db.Servers.Where(s => s.Status != ServerStatus.Disabled)
            .OrderBy(s => s.Id).Select(s => new { s.Id, s.PublicIp }).ToListAsync(ct);
        // Full checks confirmed SMTP sending IPs. Lite has no Mail Guard, so it
        // checks each server's public IP instead (step L5 blacklist check).
        var lite = string.Equals(configuration?["Kella:Edition"], "Lite", StringComparison.OrdinalIgnoreCase);
        var targets = servers.Select(server => (OrganizationId: organizationId, ServerId: server.Id,
                PublicIp: lite ? server.PublicIp
                    : settings.GetValueOrDefault(MailSendingAddress.Key(server.Id)),
                Lite: lite))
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

            var sources = await QuerySourcesAsync(ip, ct);
            await RecordSourcesAsync(db, target.OrganizationId, target.ServerId, target.PublicIp!, sources, now, ct);
            var (status, returnCode, source) = Verdict(sources);
            if (status == DnsblStatus.Unknown)
            {
                log.LogWarning("DNSBL lookup for confirmed SMTP address {SendingIp} returned no reliable verdict", ip);
                await db.SaveChangesAsync(ct);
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

                    rep.IncidentId = (await OpenIncidentAsync(scope, db, target.OrganizationId, target.ServerId, target.PublicIp!, returnCode, source, now, ct, target.Lite)).Id;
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

                        rep.IncidentId = (await OpenIncidentAsync(scope, db, target.OrganizationId, target.ServerId, target.PublicIp!, returnCode, source, now, ct, target.Lite)).Id;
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
        CancellationToken ct,
        bool lite = false)
    {
        var alertRouter = scope.ServiceProvider.GetRequiredService<IAlertRouter>();

        var inc = new Incident
        {
            OrganizationId = organizationId,
            ServerId = serverId,
            Type = lite ? "server" : "mail",
            Subtype = lite ? "server.ip_blacklisted" : "mail.ip_reputation",
            Severity = Severity.Warning,
            Title = lite ? $"Server IP {publicIp} listed on a blacklist" : $"Sending IP {publicIp} listed on DNSBL",
            Summary = $"IP {publicIp} returned {returnCode} on {source}. Outbound delivery may be affected.",
            OpenedAt = now
        };

        db.Incidents.Add(inc);
        await IncidentNumberAllocator.SaveIncidentWithRetryAsync(db, inc, ct);

        db.Findings.Add(new Finding
        {
            OrganizationId = organizationId,
            ServerId = serverId,
            RuleCode = lite ? "server.ip_blacklisted" : "mail.ip_reputation",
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
        var result = Verdict(await QuerySourcesAsync(ip, ct));
        return (result.Status, result.ReturnCode);
    }

    /// <summary>
    /// A listing on any source wins. Otherwise the IP counts as not listed
    /// only when enough sources actually answered clean: at least half of the
    /// configured sources and at least ten of them. A handful of refused or
    /// timed-out zones (common at 30+ sources) must not mask a clean result,
    /// and a mostly-failed sweep must never be reported as clean.
    /// </summary>
    public static (DnsblStatus Status, string? ReturnCode, string? Source) Verdict(IReadOnlyList<DnsblSourceResult> sources)
    {
        if (sources.FirstOrDefault(s => s.Status == DnsblSourceResult.Listed) is { } listed)
            return (DnsblStatus.Listed, listed.ReturnCode, listed.Source);
        var configured = sources.Where(s => s.Status != DnsblSourceResult.NotConfigured).ToList();
        var clean = configured.Count(s => s.Status == DnsblSourceResult.NotListed);
        return clean >= 10 && clean * 2 >= configured.Count
            ? (DnsblStatus.NotListed, null, null) : (DnsblStatus.Unknown, null, null);
    }

    public async Task<IReadOnlyList<DnsblSourceResult>> QuerySourcesAsync(IPAddress ip, CancellationToken ct)
    {
        if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            return [];
        var bytes = ip.GetAddressBytes();
        var reversed = $"{bytes[3]}.{bytes[2]}.{bytes[1]}.{bytes[0]}";
        // All zones in parallel; each query has its own 5s timeout, so one
        // slow list cannot stall the sweep.
        var queries = PublicZones
            .Select(zone => Task.Run(() => QueryAsync(zone, $"{reversed}.{zone}", ct), ct))
            .ToList();
        if (_dqsKey is not null)
            queries.Insert(0, Task.Run(
                () => QueryAsync(SpamhausSource, $"{reversed}.{_dqsKey}.zen.dq.spamhaus.net", ct), ct));
        var results = new List<DnsblSourceResult>();
        if (_dqsKey is null)
            results.Add(new DnsblSourceResult(SpamhausSource, DnsblSourceResult.NotConfigured, null));
        results.AddRange(await Task.WhenAll(queries));
        return results;
    }

    private async Task<DnsblSourceResult> QueryAsync(string source, string query, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        IPAddress[]? addresses;
        try
        {
            addresses = await resolver.ResolveAsync(query, timeout.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            addresses = null;
        }
        if (addresses == null)
            return new DnsblSourceResult(source, DnsblSourceResult.Error, null);

        string? refusal = null;
        foreach (var address in addresses)
        {
            if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
            var b = address.GetAddressBytes();
            // 127.255.255.x: the list refused the query (public resolver, rate limit or invalid key).
            if (b[0] == 127 && b[1] == 255 && b[2] == 255)
            {
                log.LogWarning("DNSBL source {Source} refused the query: returned {Code}", source, address);
                refusal = address.ToString();
                continue;
            }
            // Listed codes are 127.0.0.x with x >= 2 (127.0.0.1 is a test /
            // whitelist answer on several lists). Zones use codes well past
            // .11 (SORBS, DroneBL, SpamRATS, Mailspike), so do not cap x.
            if (b[0] == 127 && b[1] == 0 && b[2] == 0 && b[3] >= 2)
                return new DnsblSourceResult(source, DnsblSourceResult.Listed, address.ToString());
        }
        return refusal is not null
            ? new DnsblSourceResult(source, DnsblSourceResult.Refused, refusal)
            : new DnsblSourceResult(source, DnsblSourceResult.NotListed, null);
    }

    /// <summary>Extends the current row while a source's verdict is unchanged; starts a new row when it changes.</summary>
    private static async Task RecordSourcesAsync(KellaDbContext db, Guid organizationId, Guid serverId, string ip,
        IReadOnlyList<DnsblSourceResult> sources, DateTimeOffset now, CancellationToken ct)
    {
        foreach (var result in sources)
        {
            var current = await db.IpReputationChecks
                .Where(c => c.OrganizationId == organizationId && c.Ip == ip && c.Source == result.Source)
                .OrderByDescending(c => c.LastSeenAt).FirstOrDefaultAsync(ct);
            if (current is not null && current.Status == result.Status && current.ReturnCode == result.ReturnCode)
            {
                current.LastSeenAt = now;
                continue;
            }
            db.IpReputationChecks.Add(new IpReputationCheck
            {
                OrganizationId = organizationId, ServerId = serverId, Ip = ip, Source = result.Source,
                Status = result.Status, ReturnCode = result.ReturnCode, FirstSeenAt = now, LastSeenAt = now,
            });
        }
    }
}
