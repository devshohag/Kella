using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Monitoring;

/// <summary>
/// Daily SSL certificate and domain expiry checks for HTTPS monitors
/// (Lite step L5). Alerts fire once per threshold at 30, 7 and 1 days left;
/// a renewed certificate/domain (later expiry date) resets the thresholds.
/// </summary>
public sealed class ExpiryService(
    IServiceScopeFactory scopes,
    ILogger<ExpiryService> log,
    HttpClient? http = null) : BackgroundService
{
    public static readonly int[] Thresholds = [30, 7, 1];
    private readonly HttpClient _http = http ?? new HttpClient { Timeout = TimeSpan.FromSeconds(15) };

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await CheckDueAsync(DateTimeOffset.UtcNow, ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            { log.LogError(ex, "Expiry check loop encountered an error"); }
            try { await Task.Delay(TimeSpan.FromHours(1), ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    public async Task CheckDueAsync(DateTimeOffset now, CancellationToken ct = default)
    {
        List<Guid> organizations;
        using (var discovery = scopes.CreateScope())
        {
            var db = discovery.ServiceProvider.GetRequiredService<KellaDbContext>();
            organizations = await db.Organizations.Where(o => o.DisabledAt == null).Select(o => o.Id).ToListAsync(ct);
        }
        foreach (var organizationId in organizations)
        {
            using var scope = scopes.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var due = await db.Monitors
                .Where(m => m.Enabled && m.Kind == MonitorKind.Http &&
                            (m.ExpiryCheckedAt == null || m.ExpiryCheckedAt < now.AddHours(-20)))
                .ToListAsync(ct);
            foreach (var monitor in due)
            {
                if (!Uri.TryCreate(monitor.Target, UriKind.Absolute, out var uri)) continue;
                DateTimeOffset? ssl = uri.Scheme == "https"
                    ? await FetchSslExpiryAsync(uri.Host, uri.Port, ct) : null;
                var domain = await FetchDomainExpiryAsync(RegistrableDomain(uri.Host), ct);
                await ApplyExpiryAsync(scope, db, monitor, ssl, domain, now, ct);
            }
        }
    }

    /// <summary>Stores fresh expiry dates and alerts for thresholds crossed since the last check.</summary>
    public async Task ApplyExpiryAsync(IServiceScope scope, KellaDbContext db, UptimeMonitor monitor,
        DateTimeOffset? sslExpiresAt, DateTimeOffset? domainExpiresAt, DateTimeOffset now, CancellationToken ct)
    {
        monitor.ExpiryCheckedAt = now;
        if (sslExpiresAt is { } ssl)
        {
            if (monitor.SslExpiresAt is { } previous && ssl > previous.AddDays(1)) monitor.SslAlertsSent = "";
            monitor.SslExpiresAt = ssl;
            await AlertThresholdsAsync(scope, db, monitor, "SSL certificate", "ssl.expiring", ssl,
                monitor.SslAlertsSent, sent => monitor.SslAlertsSent = sent, now, ct);
        }
        if (domainExpiresAt is { } domain)
        {
            if (monitor.DomainExpiresAt is { } previous && domain > previous.AddDays(1)) monitor.DomainAlertsSent = "";
            monitor.DomainExpiresAt = domain;
            await AlertThresholdsAsync(scope, db, monitor, "Domain", "domain.expiring", domain,
                monitor.DomainAlertsSent, sent => monitor.DomainAlertsSent = sent, now, ct);
        }
        monitor.UpdatedAt = now;
        await db.SaveChangesAsync(ct);
    }

    private async Task AlertThresholdsAsync(IServiceScope scope, KellaDbContext db, UptimeMonitor monitor,
        string label, string subtype, DateTimeOffset expiresAt, string alreadySent,
        Action<string> storeSent, DateTimeOffset now, CancellationToken ct)
    {
        var due = ThresholdsDue(expiresAt, now, alreadySent);
        if (due.Count == 0) return;
        var daysLeft = Math.Max(0, (int)Math.Floor((expiresAt - now).TotalDays));
        var incident = new Incident
        {
            OrganizationId = monitor.OrganizationId,
            Type = "uptime",
            Subtype = subtype,
            Severity = daysLeft <= 1 ? Severity.Critical : Severity.Warning,
            Title = $"{label} expiring soon: {monitor.Name}",
            Summary = $"{label} for {monitor.Target} expires on {expiresAt:yyyy-MM-dd} ({daysLeft} day(s) left). Renew it before it lapses.",
            OpenedAt = now,
        };
        db.Incidents.Add(incident);
        await IncidentNumberAllocator.SaveIncidentWithRetryAsync(db, incident, ct);
        db.Findings.Add(new Finding
        {
            OrganizationId = monitor.OrganizationId,
            RuleCode = subtype,
            Severity = incident.Severity,
            Title = incident.Title,
            Summary = incident.Summary,
            Evidence = new()
            {
                ["monitorId"] = monitor.Id.ToString(),
                ["target"] = monitor.Target,
                ["expiresAt"] = expiresAt.ToString("O"),
                ["daysLeft"] = daysLeft.ToString(),
            },
            FirstSeen = now, LastSeen = now, IncidentId = incident.Id,
        });
        storeSent(string.Join(",", ParseSent(alreadySent).Concat(due).Distinct().OrderByDescending(x => x)));
        await db.SaveChangesAsync(ct);
        try { await scope.ServiceProvider.GetRequiredService<IAlertRouter>().RouteAsync(incident, ct); }
        catch (Exception ex) { log.LogError(ex, "Failed to route expiry alert for monitor {MonitorId}", monitor.Id); }
    }

    public static List<int> ThresholdsDue(DateTimeOffset expiresAt, DateTimeOffset now, string alreadySent)
    {
        var sent = ParseSent(alreadySent);
        var daysLeft = (expiresAt - now).TotalDays;
        return Thresholds.Where(t => daysLeft <= t && !sent.Contains(t)).ToList();
    }

    private static HashSet<int> ParseSent(string value) =>
        value.Split(',', StringSplitOptions.RemoveEmptyEntries)
            .Select(x => int.TryParse(x, out var n) ? n : -1).Where(n => n > 0).ToHashSet();

    public async Task<DateTimeOffset?> FetchSslExpiryAsync(string host, int port, CancellationToken ct)
    {
        if (await MonitorService.ValidatePublicHostAsync(host, ct) is not null) return null;
        try
        {
            using var client = new TcpClient();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            await client.ConnectAsync(host, port, timeout.Token);
            using var ssl = new SslStream(client.GetStream(), false,
                (_, _, _, _) => true); // expiry read only; validity is the browser's job
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
            }, timeout.Token);
            return ssl.RemoteCertificate is X509Certificate2 cert
                ? new DateTimeOffset(cert.NotAfter.ToUniversalTime()) : null;
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException
                                       or System.Security.Authentication.AuthenticationException)
        {
            log.LogWarning("SSL expiry check failed for {Host}: {Error}", host, ex.Message);
            return null;
        }
    }

    public async Task<DateTimeOffset?> FetchDomainExpiryAsync(string domain, CancellationToken ct)
    {
        if (domain.Length == 0 || !domain.Contains('.')) return null;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get,
                $"https://rdap.org/domain/{Uri.EscapeDataString(domain)}");
            request.Headers.Accept.ParseAdd("application/rdap+json");
            using var response = await _http.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode) return null;
            return ParseRdapExpiry(await response.Content.ReadAsStringAsync(ct));
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            log.LogWarning("Domain expiry check failed for {Domain}: {Error}", domain, ex.Message);
            return null;
        }
    }

    public static DateTimeOffset? ParseRdapExpiry(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("events", out var events)) return null;
            foreach (var e in events.EnumerateArray())
            {
                if (e.TryGetProperty("eventAction", out var action) &&
                    action.GetString()?.Equals("expiration", StringComparison.OrdinalIgnoreCase) == true &&
                    e.TryGetProperty("eventDate", out var date) &&
                    DateTimeOffset.TryParse(date.GetString(), out var parsed))
                    return parsed.ToUniversalTime();
            }
        }
        catch (JsonException) { }
        return null;
    }

    /// <summary>Last two labels; good enough for RDAP lookup of common domains.</summary>
    public static string RegistrableDomain(string host)
    {
        var labels = host.Trim().TrimEnd('.').ToLowerInvariant()
            .Split('.', StringSplitOptions.RemoveEmptyEntries);
        return labels.Length <= 2 ? string.Join(".", labels) : string.Join(".", labels[^2..]);
    }
}
