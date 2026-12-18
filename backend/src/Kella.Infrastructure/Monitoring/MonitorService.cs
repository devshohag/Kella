using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Monitoring;

public sealed record MonitorCheckResult(bool Ok, int? LatencyMs, int? StatusCode, string? Error);

/// <summary>
/// Central uptime / TCP / heartbeat monitoring (Lite step L4). Checks run from
/// the worker so a dead server is still reported. Three consecutive failures
/// open one <c>uptime.down</c> incident; the first success resolves it.
/// Checks run from the central worker (single location unless the operator
/// configures a second-location checker, see SecondaryChecker); the third failure is confirmed
/// by one immediate re-check after a short delay before the incident opens
/// (config <c>Kella:Monitoring:ConfirmDownCheck</c>, default on;
/// <c>Kella:Monitoring:ConfirmDelaySeconds</c>, default 30), so a transient
/// network blip at the checker does not page anyone. Heartbeat monitors skip
/// confirmation: their grace period already absorbed the delay.
/// Targets are validated against private/reserved addresses before every
/// check so a monitor cannot be used to probe the central host's network.
/// </summary>
public sealed class MonitorService(
    IServiceScopeFactory scopes,
    ILogger<MonitorService> log,
    HttpClient? http = null,
    Microsoft.Extensions.Configuration.IConfiguration? configuration = null) : BackgroundService
{
    public const int FailuresBeforeIncident = 3;

    /// <summary>Confirm a would-be down incident with one immediate re-check.</summary>
    public bool ConfirmDownCheck { get; set; } =
        !bool.TryParse(configuration?["Kella:Monitoring:ConfirmDownCheck"], out var confirm) || confirm;

    /// <summary>Wait before the confirmation re-check.</summary>
    public TimeSpan ConfirmDelay { get; set; } =
        int.TryParse(configuration?["Kella:Monitoring:ConfirmDelaySeconds"], out var delaySec) && delaySec >= 0
            ? TimeSpan.FromSeconds(delaySec) : TimeSpan.FromSeconds(30);

    /// <summary>Optional second-location checker (operator-configured).</summary>
    public SecondaryChecker Secondary { get; } = new(configuration);

    /// <summary>Test seam: substitute the second-location verdict.</summary>
    public Func<UptimeMonitor, CancellationToken, Task<MonitorCheckResult?>>? SecondaryCheckOverride { get; set; }

    public bool SecondaryConfigured => SecondaryCheckOverride is not null || Secondary.Configured;

    /// <summary>Delay implementation; tests substitute an instant one.</summary>
    public Func<TimeSpan, CancellationToken, Task> DelayAsync { get; set; } = Task.Delay;
    private readonly HttpClient _http = http ?? new HttpClient(
        new SocketsHttpHandler { AllowAutoRedirect = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) })
        { Timeout = TimeSpan.FromSeconds(10) };

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await CheckDueAsync(DateTimeOffset.UtcNow, ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            { log.LogError(ex, "UptimeMonitor check loop encountered an error"); }
            try { await Task.Delay(TimeSpan.FromSeconds(15), ct); }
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
            await CheckOrganizationAsync(organizationId, now, ct);
    }

    public async Task CheckOrganizationAsync(Guid organizationId, DateTimeOffset now, CancellationToken ct = default)
    {
        using var scope = scopes.CreateScope();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var monitors = await db.Monitors.Where(m => m.Enabled).OrderBy(m => m.Id).ToListAsync(ct);
        foreach (var monitor in monitors)
        {
            // Maintenance window (Phase E): paused monitors never alert.
            if (monitor.PausedUntil is { } pausedUntil && pausedUntil > now) continue;
            if (monitor.Kind == MonitorKind.Heartbeat)
            {
                await CheckHeartbeatAsync(scope, db, monitor, now, ct);
                continue;
            }
            if (monitor.LastCheckedAt is { } last && last.AddSeconds(monitor.IntervalSec) > now) continue;
            Task<MonitorCheckResult> CheckAsync() => monitor.Kind == MonitorKind.Tcp
                ? CheckTcpAsync(monitor.Target, monitor.Port ?? 443, ct)
                : CheckHttpAsync(monitor.Target, ct, monitor.Keyword, monitor.KeywordMustContain, monitor.ResponseTimeThresholdMs);
            var result = await CheckAsync();
            await ApplyResultAsync(scope, db, monitor, result, now, ct, confirmCheck: CheckAsync);
        }
        // History is bounded: keep 90 days of check rows.
        var cutoff = now.AddDays(-90);
        var stale = await db.MonitorChecks.Where(c => c.Ts < cutoff).Take(1000).ToListAsync(ct);
        if (stale.Count > 0) { db.MonitorChecks.RemoveRange(stale); await db.SaveChangesAsync(ct); }
    }

    private async Task CheckHeartbeatAsync(IServiceScope scope, KellaDbContext db, UptimeMonitor monitor,
        DateTimeOffset now, CancellationToken ct)
    {
        var reference = monitor.LastPingAt ?? monitor.CreatedAt;
        var deadline = reference.AddSeconds(monitor.IntervalSec + monitor.GraceSec);
        if (now <= deadline || monitor.Status == MonitorStatus.Down) return;
        // A missed heartbeat is already past its grace period: count it as the
        // full failure threshold so the incident opens on the first sweep.
        monitor.ConsecutiveFailures = FailuresBeforeIncident;
        await ApplyResultAsync(scope, db, monitor,
            new MonitorCheckResult(false, null, null,
                $"No heartbeat since {reference:u} (expected every {monitor.IntervalSec}s + {monitor.GraceSec}s grace)."),
            now, ct, countFailure: false);
    }

    /// <summary>Records one result, updates monitor state and opens/resolves the down incident.</summary>
    public async Task ApplyResultAsync(IServiceScope scope, KellaDbContext db, UptimeMonitor monitor,
        MonitorCheckResult result, DateTimeOffset now, CancellationToken ct, bool countFailure = true,
        Func<Task<MonitorCheckResult>>? confirmCheck = null, bool confirmed = false, string? confirmNote = null)
    {
        monitor.LastCheckedAt = now;
        monitor.LastLatencyMs = result.LatencyMs;
        monitor.LastStatusCode = result.StatusCode;
        monitor.LastError = result.Ok ? null : result.Error;
        monitor.UpdatedAt = now;
        db.MonitorChecks.Add(new MonitorCheck
        {
            OrganizationId = monitor.OrganizationId, MonitorId = monitor.Id, Ts = now,
            Ok = result.Ok, LatencyMs = result.LatencyMs, StatusCode = result.StatusCode,
            Error = result.Ok ? null : result.Error,
        });

        if (result.Ok)
        {
            monitor.ConsecutiveFailures = 0;
            monitor.LastSuccessAt = now;
            var wasDown = monitor.Status == MonitorStatus.Down;
            monitor.Status = MonitorStatus.Up;
            if (wasDown && monitor.IncidentId is Guid incidentId)
            {
                var incident = await db.Incidents.FirstOrDefaultAsync(i => i.Id == incidentId, ct);
                if (incident is { Status: IncidentStatus.Open or IncidentStatus.Contained })
                {
                    incident.Status = IncidentStatus.Resolved;
                    incident.ResolvedAt = now;
                    incident.Summary = $"{incident.Summary} Recovered at {now:u}.";
                }
                monitor.IncidentId = null;
            }
            await db.SaveChangesAsync(ct);
            return;
        }

        if (countFailure) monitor.ConsecutiveFailures++;
        monitor.LastFailureAt = now;
        // False-alert guard: before opening the incident, wait briefly and
        // re-check once. A success there resets the failure streak with no
        // incident and no alert; another failure opens it as confirmed.
        if (ConfirmDownCheck && confirmCheck is not null &&
            monitor.ConsecutiveFailures >= FailuresBeforeIncident && monitor.Status != MonitorStatus.Down)
        {
            await db.SaveChangesAsync(ct);
            await DelayAsync(ConfirmDelay, ct);
            var confirmResult = await confirmCheck();
            if (!confirmResult.Ok && SecondaryConfigured)
            {
                // Second location must also fail before we page anyone. A
                // success there means the outage is local to our checker;
                // an inconclusive answer falls back to the local re-check so
                // a dead checker never suppresses a real outage.
                var secondary = SecondaryCheckOverride is not null
                    ? await SecondaryCheckOverride(monitor, ct)
                    : await Secondary.CheckAsync(monitor, ct);
                if (secondary is { Ok: true })
                {
                    await ApplyResultAsync(scope, db, monitor, secondary, now.Add(ConfirmDelay), ct,
                        confirmed: true);
                    return;
                }
                await ApplyResultAsync(scope, db, monitor, confirmResult, now.Add(ConfirmDelay), ct,
                    confirmed: true,
                    confirmNote: secondary is null
                        ? "confirmed by an immediate re-check (second location unreachable)"
                        : $"confirmed by an immediate re-check and {Secondary.Name}");
                return;
            }
            await ApplyResultAsync(scope, db, monitor, confirmResult, now.Add(ConfirmDelay), ct,
                confirmed: true);
            return;
        }
        if (monitor.ConsecutiveFailures >= FailuresBeforeIncident && monitor.Status != MonitorStatus.Down)
        {
            monitor.Status = MonitorStatus.Down;
            var incident = new Incident
            {
                OrganizationId = monitor.OrganizationId,
                Type = "uptime",
                Subtype = monitor.Kind == MonitorKind.Heartbeat ? "uptime.heartbeat_missed" : "uptime.down",
                Severity = Severity.Down,
                Title = monitor.Kind == MonitorKind.Heartbeat
                    ? $"Heartbeat missed: {monitor.Name}"
                    : $"UptimeMonitor down: {monitor.Name}",
                Summary = $"{monitor.Name} ({Describe(monitor)}) failed {monitor.ConsecutiveFailures} checks in a row" +
                          $"{(confirmed ? $", {confirmNote ?? "confirmed by an immediate re-check"}" : "")}. " +
                          $"Last error: {result.Error ?? "unknown"}.",
                OpenedAt = now,
            };
            db.Incidents.Add(incident);
            await IncidentNumberAllocator.SaveIncidentWithRetryAsync(db, incident, ct);
            monitor.IncidentId = incident.Id;
            db.Findings.Add(new Finding
            {
                OrganizationId = monitor.OrganizationId,
                RuleCode = incident.Subtype!,
                Severity = Severity.Down,
                Title = incident.Title,
                Summary = incident.Summary,
                Evidence = new()
                {
                    ["monitorId"] = monitor.Id.ToString(),
                    ["target"] = Describe(monitor),
                    ["error"] = result.Error ?? "",
                },
                FirstSeen = now, LastSeen = now, IncidentId = incident.Id,
            });
            await db.SaveChangesAsync(ct);
            try { await scope.ServiceProvider.GetRequiredService<IAlertRouter>().RouteAsync(incident, ct); }
            catch (Exception ex) { log.LogError(ex, "Failed to route alert for monitor {MonitorId}", monitor.Id); }
            return;
        }
        await db.SaveChangesAsync(ct);
    }

    public static string Describe(UptimeMonitor monitor) => monitor.Kind switch
    {
        MonitorKind.Tcp => $"{monitor.Target}:{monitor.Port}",
        MonitorKind.Heartbeat => "heartbeat",
        _ => monitor.Target,
    };

    public async Task<MonitorCheckResult> CheckHttpAsync(string url, CancellationToken ct,
        string? keyword = null, bool keywordMustContain = true, int? responseTimeThresholdMs = null)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            uri.Scheme is not ("http" or "https") || uri.UserInfo.Length > 0)
            return new(false, null, null, "Invalid URL.");
        var safety = await ValidatePublicHostAsync(uri.Host, ct);
        if (safety is not null) return new(false, null, null, safety);
        var sw = Stopwatch.StartNew();
        try
        {
            using var response = await _http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct);
            var code = (int)response.StatusCode;
            string? body = null;
            if (!string.IsNullOrEmpty(keyword) && code is >= 200 and < 400)
            {
                // Bounded read: keyword must appear in the first 256 KB.
                await using var stream = await response.Content.ReadAsStreamAsync(ct);
                var buffer = new byte[256 * 1024];
                var read = 0;
                int n;
                while (read < buffer.Length && (n = await stream.ReadAsync(buffer.AsMemory(read), ct)) > 0)
                    read += n;
                body = System.Text.Encoding.UTF8.GetString(buffer, 0, read);
            }
            sw.Stop();
            var latency = (int)sw.ElapsedMilliseconds;
            if (code is < 200 or >= 400)
                return new(false, latency, code, $"HTTP {code}");
            if (body is not null && keyword is not null)
            {
                var found = body.Contains(keyword, StringComparison.OrdinalIgnoreCase);
                if (keywordMustContain && !found)
                    return new(false, latency, code, $"Keyword not found: \"{keyword}\"");
                if (!keywordMustContain && found)
                    return new(false, latency, code, $"Forbidden keyword found: \"{keyword}\"");
            }
            if (responseTimeThresholdMs is { } threshold && latency > threshold)
                return new(false, latency, code, $"Slow response: {latency} ms (limit {threshold} ms)");
            return new(true, latency, code, null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            sw.Stop();
            return new(false, (int)sw.ElapsedMilliseconds, null, Trim(ex.Message));
        }
    }

    public async Task<MonitorCheckResult> CheckTcpAsync(string host, int port, CancellationToken ct)
    {
        var safety = await ValidatePublicHostAsync(host, ct);
        if (safety is not null) return new(false, null, null, safety);
        var sw = Stopwatch.StartNew();
        try
        {
            using var client = new TcpClient();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            await client.ConnectAsync(host, port, timeout.Token);
            sw.Stop();
            return new(true, (int)sw.ElapsedMilliseconds, null, null);
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException)
        {
            sw.Stop();
            return new(false, (int)sw.ElapsedMilliseconds, null, Trim(ex.Message));
        }
    }

    /// <summary>Returns an error string when the host is not a public target, else null.</summary>
    public static async Task<string?> ValidatePublicHostAsync(string host, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(host) || host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase))
            return "Target host is not allowed.";
        IPAddress[] addresses;
        if (IPAddress.TryParse(host, out var literal)) addresses = [literal];
        else
        {
            try { addresses = await Dns.GetHostAddressesAsync(host, ct); }
            catch (SocketException) { return "DNS lookup failed."; }
        }
        if (addresses.Length == 0) return "DNS lookup returned no addresses.";
        return addresses.Any(IsPrivateOrReserved) ? "Target resolves to a private or reserved address." : null;
    }

    public static bool IsPrivateOrReserved(IPAddress address)
    {
        if (IPAddress.IsLoopback(address)) return true;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        var b = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
            return b[0] is 0 or 10 or 127 ||
                   (b[0] == 172 && b[1] is >= 16 and <= 31) ||
                   (b[0] == 192 && b[1] == 168) ||
                   (b[0] == 169 && b[1] == 254) ||
                   (b[0] == 100 && b[1] is >= 64 and <= 127) ||
                   b[0] >= 224;
        return address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6Multicast ||
               (b[0] & 0xfe) == 0xfc; // fc00::/7 unique local
    }

    private static string Trim(string value) => value.Length <= 300 ? value : value[..300];
}
