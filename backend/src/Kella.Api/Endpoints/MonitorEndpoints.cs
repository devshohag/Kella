using System.Text.RegularExpressions;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Monitoring;
using Kella.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public sealed record MonitorInput(string Name, string Kind, string? Target, int? Port,
    int? IntervalSec, int? GraceSec, bool? Enabled, bool? ShowOnStatusPage,
    string? Keyword = null, bool? KeywordMustContain = null, int? ResponseTimeThresholdMs = null);
public sealed record PauseInput(int? Minutes);
public sealed record ImportPreviewInput(string? ApiKey, string? Payload);
public sealed record ImportInput(List<MonitorInput> Items);
public sealed record StatusPageInput(string Slug, string? Title, bool Enabled);

/// <summary>
/// Uptime / TCP / heartbeat monitors, public status page and heartbeat ping
/// (Lite step L4). Dashboard routes are org-scoped; the status page and ping
/// routes are anonymous and resolve the organization from the slug/token only.
/// </summary>
public static partial class MonitorEndpoints
{
    [GeneratedRegex("^[a-z0-9][a-z0-9-]{1,62}$")]
    private static partial Regex SlugPattern();

    public static void MapMonitorEndpoints(this WebApplication app, bool requireAuth)
    {
        var g = app.MapGroup("/api/monitors").AddEndpointFilter<RequireOrgFilter>();
        if (requireAuth) g.RequireAuthorization();
        var write = g.MapGroup("").AddEndpointFilter<ResponderFilter>();

        g.MapGet("/", async (KellaDbContext db, IConfiguration config, CancellationToken ct) =>
        {
            var monitors = await db.Monitors.AsNoTracking().OrderBy(m => m.Name).ToListAsync(ct);
            // 30-day daily buckets for the uptime strip. Days with no retained
            // checks report checks=0 so the UI can show "no data", never fake 100%.
            var today = DateOnly.FromDateTime(DateTime.UtcNow);
            var since = new DateTimeOffset(today.AddDays(-29).ToDateTime(TimeOnly.MinValue), TimeSpan.Zero);
            var checks = await db.MonitorChecks.AsNoTracking()
                .Where(c => c.Ts >= since)
                .Select(c => new { c.MonitorId, c.Ts, c.Ok, c.LatencyMs }).ToListAsync(ct);
            var dayAgo = DateTimeOffset.UtcNow.AddHours(-24);
            return Results.Ok(monitors.Select(m =>
            {
                var mine = checks.Where(c => c.MonitorId == m.Id).ToList();
                var days = Enumerable.Range(0, 30).Select(offset =>
                {
                    var day = today.AddDays(offset - 29);
                    var dayChecks = mine.Where(c => DateOnly.FromDateTime(c.Ts.UtcDateTime) == day).ToList();
                    return new
                    {
                        date = day.ToString("yyyy-MM-dd"),
                        checks = dayChecks.Count,
                        failures = dayChecks.Count(c => !c.Ok),
                        uptimePct = dayChecks.Count == 0 ? (double?)null
                            : Math.Round(100d * dayChecks.Count(c => c.Ok) / dayChecks.Count, 2),
                    };
                }).ToList();
                double? uptimePct = mine.Count == 0 ? null
                    : Math.Round(100d * mine.Count(c => c.Ok) / mine.Count, 2);
                // Response-time sparkline: last 48 checks with a latency in
                // the past 24h, oldest first. Real points only, no filling.
                var recentLatencies = mine
                    .Where(c => c.Ts >= dayAgo && c.LatencyMs is not null)
                    .OrderBy(c => c.Ts).TakeLast(48)
                    .Select(c => new { ts = c.Ts, latencyMs = c.LatencyMs!.Value, ok = c.Ok })
                    .ToList();
                return ToDto(m, null, uptimePct, days, recentLatencies,
                    new SecondaryChecker(config).Configured ? 2 : 1);
            }));
        });

        write.MapPost("/", async (MonitorInput input, KellaDbContext db, OrgContext org,
            PlanLimitService plans, CancellationToken ct) =>
        {
            var organizationId = org.OrganizationId!.Value;
            var current = await db.Monitors.CountAsync(ct);
            var check = await plans.CheckMonitorAsync(organizationId, current, ct);
            if (!check.Allowed) return PlanEndpoints.PlanLimitError(check);
            var plan = await plans.GetAsync(organizationId, ct);
            var (monitor, error) = await BuildAsync(input, organizationId, plan?.MonitorIntervalSec ?? 60, ct);
            if (error is not null) return Results.Problem(error, statusCode: 400);
            string? pingToken = null;
            if (monitor!.Kind == MonitorKind.Heartbeat)
            {
                pingToken = Tokens.Create("khb_");
                monitor.PingTokenHash = Tokens.Hash(pingToken);
            }
            db.Monitors.Add(monitor);
            Audit(db, organizationId, "monitor.created", monitor.Id);
            await db.SaveChangesAsync(ct);
            return Results.Created($"/api/monitors/{monitor.Id}", ToDto(monitor, pingToken));
        });

        // Import from UptimeRobot (API key used once, never stored) or pasted
        // JSON/CSV. Preview first; nothing is created until the user selects.
        write.MapPost("/import/preview", async (ImportPreviewInput input, KellaDbContext db, CancellationToken ct) =>
        {
            string payload;
            if (!string.IsNullOrWhiteSpace(input.ApiKey))
            {
                try { payload = await FetchUptimeRobotAsync(input.ApiKey.Trim(), ct); }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
                { return Results.Problem("Could not reach UptimeRobot. Check the API key and try again.", statusCode: 502); }
            }
            else if (!string.IsNullOrWhiteSpace(input.Payload)) payload = input.Payload;
            else return Results.Problem("Provide an UptimeRobot API key or paste JSON/CSV.", statusCode: 400);
            if (payload.Length > 2_000_000) return Results.Problem("Import payload is too large.", statusCode: 413);
            List<ImportCandidate> candidates;
            try { candidates = MonitorImport.Parse(payload); }
            catch (Exception ex) when (ex is FormatException or System.Text.Json.JsonException)
            { return Results.Problem(ex.Message, statusCode: 400); }
            var existing = await db.Monitors.AsNoTracking()
                .Select(m => new { m.Kind, m.Target, m.Port, m.Name }).ToListAsync(ct);
            bool Duplicate(ImportCandidate c) => existing.Any(m =>
                c.Kind == "heartbeat"
                    ? m.Kind == MonitorKind.Heartbeat && m.Name.Equals(c.Name, StringComparison.OrdinalIgnoreCase)
                    : string.Equals(Normalize(m.Target), Normalize(c.Target), StringComparison.OrdinalIgnoreCase) &&
                      (c.Kind != "tcp" || m.Port == c.Port));
            return Results.Ok(new
            {
                items = candidates.Select(c => new
                {
                    name = c.Name, kind = c.Kind, target = c.Target, port = c.Port,
                    intervalSec = c.IntervalSec, keyword = c.Keyword,
                    keywordMustContain = c.KeywordMustContain,
                    supported = c.Supported, reason = c.Reason, duplicate = Duplicate(c),
                }),
            });
        });

        write.MapPost("/import", async (ImportInput input, KellaDbContext db, OrgContext org,
            PlanLimitService plans, CancellationToken ct) =>
        {
            var organizationId = org.OrganizationId!.Value;
            var items = input.Items ?? [];
            if (items.Count is 0 or > MonitorImport.MaxCandidates)
                return Results.Problem("Select between 1 and 500 monitors to import.", statusCode: 400);
            var plan = await plans.GetAsync(organizationId, ct);
            var existing = await db.Monitors.AsNoTracking()
                .Select(m => new { m.Kind, m.Target, m.Port, m.Name }).ToListAsync(ct);
            var created = new List<object>();
            var skipped = new List<object>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in items)
            {
                var key = $"{item.Kind}|{Normalize(item.Target)}|{item.Port}|{(item.Kind == "heartbeat" ? item.Name : "")}";
                var duplicate = !seen.Add(key) || existing.Any(m =>
                    item.Kind == "heartbeat"
                        ? m.Kind == MonitorKind.Heartbeat && m.Name.Equals(item.Name, StringComparison.OrdinalIgnoreCase)
                        : string.Equals(Normalize(m.Target), Normalize(item.Target), StringComparison.OrdinalIgnoreCase) &&
                          (item.Kind != "tcp" || m.Port == item.Port));
                if (duplicate) { skipped.Add(new { name = item.Name, reason = "Already exists." }); continue; }
                var current = await db.Monitors.CountAsync(ct) + created.Count;
                var check = await plans.CheckMonitorAsync(organizationId, current, ct);
                if (!check.Allowed) { skipped.Add(new { name = item.Name, reason = "Plan monitor limit reached." }); continue; }
                // Imported intervals faster than the plan allows are clamped
                // to the plan minimum instead of failing the whole import.
                var clamped = item with
                {
                    IntervalSec = Math.Max(item.IntervalSec ?? 300, plan?.MonitorIntervalSec ?? 60),
                };
                var (monitor, error) = await BuildAsync(clamped, organizationId, plan?.MonitorIntervalSec ?? 60, ct);
                if (error is not null) { skipped.Add(new { name = item.Name, reason = error }); continue; }
                string? pingToken = null;
                if (monitor!.Kind == MonitorKind.Heartbeat)
                {
                    pingToken = Tokens.Create("khb_");
                    monitor.PingTokenHash = Tokens.Hash(pingToken);
                }
                db.Monitors.Add(monitor);
                created.Add(ToDto(monitor, pingToken));
            }
            if (created.Count > 0)
            {
                Audit(db, organizationId, "monitor.imported", organizationId);
                await db.SaveChangesAsync(ct);
            }
            return Results.Ok(new { created, skipped });
        });

        write.MapPut("/{id:guid}", async (Guid id, MonitorInput input, KellaDbContext db, OrgContext org,
            PlanLimitService plans, CancellationToken ct) =>
        {
            var monitor = await db.Monitors.FirstOrDefaultAsync(m => m.Id == id, ct);
            if (monitor is null) return Results.NotFound();
            var plan = await plans.GetAsync(org.OrganizationId!.Value, ct);
            var (updated, error) = await BuildAsync(input, monitor.OrganizationId, plan?.MonitorIntervalSec ?? 60, ct);
            if (error is not null) return Results.Problem(error, statusCode: 400);
            monitor.Name = updated!.Name;
            monitor.Kind = updated.Kind;
            monitor.Target = updated.Target;
            monitor.Port = updated.Port;
            monitor.IntervalSec = updated.IntervalSec;
            monitor.GraceSec = updated.GraceSec;
            monitor.Enabled = updated.Enabled;
            monitor.ShowOnStatusPage = updated.ShowOnStatusPage;
            monitor.Keyword = updated.Keyword;
            monitor.KeywordMustContain = updated.KeywordMustContain;
            monitor.ResponseTimeThresholdMs = updated.ResponseTimeThresholdMs;
            monitor.UpdatedAt = DateTimeOffset.UtcNow;
            Audit(db, monitor.OrganizationId, "monitor.updated", monitor.Id);
            await db.SaveChangesAsync(ct);
            return Results.Ok(ToDto(monitor, null));
        });

        write.MapDelete("/{id:guid}", async (Guid id, KellaDbContext db, CancellationToken ct) =>
        {
            var monitor = await db.Monitors.FirstOrDefaultAsync(m => m.Id == id, ct);
            if (monitor is null) return Results.NotFound();
            db.MonitorChecks.RemoveRange(await db.MonitorChecks.Where(c => c.MonitorId == id).ToListAsync(ct));
            db.Monitors.Remove(monitor);
            Audit(db, monitor.OrganizationId, "monitor.deleted", monitor.Id);
            await db.SaveChangesAsync(ct);
            return Results.NoContent();
        });

        write.MapPost("/{id:guid}/ping-token", async (Guid id, KellaDbContext db, CancellationToken ct) =>
        {
            var monitor = await db.Monitors.FirstOrDefaultAsync(m => m.Id == id, ct);
            if (monitor is null) return Results.NotFound();
            if (monitor.Kind != MonitorKind.Heartbeat)
                return Results.Problem("Only heartbeat monitors have a ping token.", statusCode: 400);
            var token = Tokens.Create("khb_");
            monitor.PingTokenHash = Tokens.Hash(token);
            await db.SaveChangesAsync(ct);
            return Results.Ok(ToDto(monitor, token));
        });

        write.MapPost("/{id:guid}/pause", async (Guid id, PauseInput input, KellaDbContext db, CancellationToken ct) =>
        {
            var monitor = await db.Monitors.FirstOrDefaultAsync(m => m.Id == id, ct);
            if (monitor is null) return Results.NotFound();
            var minutes = input.Minutes ?? 60;
            monitor.PausedUntil = minutes <= 0 ? null
                : DateTimeOffset.UtcNow.AddMinutes(Math.Min(minutes, 60 * 24 * 30));
            monitor.UpdatedAt = DateTimeOffset.UtcNow;
            Audit(db, monitor.OrganizationId, minutes <= 0 ? "monitor.resumed" : "monitor.paused", monitor.Id);
            await db.SaveChangesAsync(ct);
            return Results.Ok(ToDto(monitor, null));
        });

        g.MapGet("/{id:guid}/history", async (Guid id, KellaDbContext db, CancellationToken ct) =>
        {
            if (!await db.Monitors.AnyAsync(m => m.Id == id, ct)) return Results.NotFound();
            var since = DateTimeOffset.UtcNow.AddDays(-7);
            var checks = await db.MonitorChecks.AsNoTracking()
                .Where(c => c.MonitorId == id && c.Ts >= since)
                .OrderBy(c => c.Ts).Take(5000).ToListAsync(ct);
            var total = checks.Count;
            var ok = checks.Count(c => c.Ok);
            return Results.Ok(new
            {
                uptimePct = total == 0 ? (double?)null : Math.Round(100d * ok / total, 2),
                checks = checks.Select(c => new
                {
                    ts = c.Ts, ok = c.Ok, latencyMs = c.LatencyMs, statusCode = c.StatusCode, error = c.Error,
                }),
            });
        });

        // Status page settings (dashboard) + public view.
        var settings = app.MapGroup("/api/status-page").AddEndpointFilter<RequireOrgFilter>();
        if (requireAuth) settings.RequireAuthorization();
        settings.MapGet("/", async (KellaDbContext db, CancellationToken ct) =>
        {
            var page = await db.StatusPages.AsNoTracking().FirstOrDefaultAsync(ct);
            return Results.Ok(page is null
                ? new { slug = (string?)null, title = "Status", enabled = false }
                : new { slug = (string?)page.Slug, title = page.Title, enabled = page.Enabled });
        });
        settings.MapGroup("").AddEndpointFilter<AdminFilter>().MapPut("/",
            async (StatusPageInput input, KellaDbContext db, OrgContext org, CancellationToken ct) =>
            {
                var slug = input.Slug?.Trim().ToLowerInvariant() ?? "";
                if (!SlugPattern().IsMatch(slug))
                    return Results.Problem("Slug must be 2-63 lowercase letters, digits or hyphens.", statusCode: 400);
                var organizationId = org.OrganizationId!.Value;
                var page = await db.StatusPages.FirstOrDefaultAsync(ct);
                if (page is null)
                {
                    page = new StatusPage { OrganizationId = organizationId, Slug = slug };
                    db.StatusPages.Add(page);
                }
                page.Slug = slug;
                page.Title = string.IsNullOrWhiteSpace(input.Title) ? "Status" : input.Title.Trim()[..Math.Min(120, input.Title.Trim().Length)];
                page.Enabled = input.Enabled;
                page.UpdatedAt = DateTimeOffset.UtcNow;
                Audit(db, organizationId, "status_page.updated", organizationId);
                try { await db.SaveChangesAsync(ct); }
                catch (DbUpdateException)
                { return Results.Problem("That slug is already taken.", statusCode: 409); }
                return Results.Ok(new { slug = page.Slug, title = page.Title, enabled = page.Enabled });
            });

        app.MapGet("/api/public/status/{slug}", async (string slug, KellaDbContext db,
            OrgContext org, CancellationToken ct) =>
        {
            var organizationId = await CredentialOrganization.StatusPageAsync(db, slug.ToLowerInvariant(), ct);
            if (organizationId is not Guid id || !await db.IsOrganizationActiveAsync(id, ct))
                return Results.NotFound();
            org.Set(id);
            var page = await db.StatusPages.AsNoTracking().FirstOrDefaultAsync(ct);
            if (page is null || !page.Enabled) return Results.NotFound();
            var monitors = await db.Monitors.AsNoTracking()
                .Where(m => m.Enabled && m.ShowOnStatusPage).OrderBy(m => m.Name).ToListAsync(ct);
            var since = DateTimeOffset.UtcNow.AddDays(-30);
            var checks = await db.MonitorChecks.AsNoTracking()
                .Where(c => c.Ts >= since).Select(c => new { c.MonitorId, c.Ok }).ToListAsync(ct);
            // Public view: name, status and uptime only. Targets, errors and IPs stay private.
            return Results.Ok(new
            {
                title = page.Title,
                updatedAt = DateTimeOffset.UtcNow,
                monitors = monitors.Select(m =>
                {
                    var mine = checks.Where(c => c.MonitorId == m.Id).ToList();
                    return new
                    {
                        name = m.Name,
                        status = m.Status.ToString().ToLowerInvariant(),
                        uptimePct = mine.Count == 0 ? (double?)null
                            : Math.Round(100d * mine.Count(c => c.Ok) / mine.Count, 2),
                    };
                }),
            });
        }).AllowAnonymous().RequireRateLimiting("webhook");

        app.MapMethods("/api/heartbeat/{token}", ["GET", "POST"],
            async (string token, KellaDbContext db, OrgContext org, IServiceProvider services, CancellationToken ct) =>
            {
                var hash = Tokens.Hash(token);
                var organizationId = await CredentialOrganization.HeartbeatAsync(db, hash, ct);
                if (organizationId is not Guid id || !await db.IsOrganizationActiveAsync(id, ct))
                    return Results.NotFound();
                org.Set(id);
                var monitor = await db.Monitors.FirstOrDefaultAsync(m => m.PingTokenHash == hash, ct);
                if (monitor is null || !monitor.Enabled) return Results.NotFound();
                var now = DateTimeOffset.UtcNow;
                monitor.LastPingAt = now;
                var monitorService = services.GetRequiredService<MonitorService>();
                using var scope = services.CreateScope();
                scope.ServiceProvider.GetRequiredService<OrgContext>().Set(id);
                var scopedDb = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
                var scoped = await scopedDb.Monitors.FirstAsync(m => m.Id == monitor.Id, ct);
                scoped.LastPingAt = now;
                await monitorService.ApplyResultAsync(scope, scopedDb, scoped,
                    new MonitorCheckResult(true, null, null, null), now, ct);
                return Results.Ok(new { ok = true, monitor = monitor.Name });
            }).AllowAnonymous().RequireRateLimiting("webhook");
    }

    private static string Normalize(string? target) =>
        (target ?? "").Trim().TrimEnd('/').ToLowerInvariant();

    private static async Task<string> FetchUptimeRobotAsync(string apiKey, CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["api_key"] = apiKey, ["format"] = "json", ["logs"] = "0",
        });
        using var response = await http.PostAsync("https://api.uptimerobot.com/v2/getMonitors", content, ct);
        var body = await response.Content.ReadAsStringAsync(ct);
        if (!response.IsSuccessStatusCode || body.Contains("\"stat\":\"fail\""))
            throw new HttpRequestException("UptimeRobot rejected the request.");
        return body;
    }

    private static async Task<(UptimeMonitor? UptimeMonitor, string? Error)> BuildAsync(
        MonitorInput input, Guid organizationId, int minIntervalSec, CancellationToken ct)
    {
        var name = input.Name?.Trim() ?? "";
        if (name.Length is < 1 or > 120) return (null, "Name is required (max 120 characters).");
        if (!Enum.TryParse<MonitorKind>(input.Kind, true, out var kind) || !Enum.IsDefined(kind))
            return (null, "Kind must be http, tcp or heartbeat.");
        var interval = input.IntervalSec ?? Math.Max(minIntervalSec, 60);
        if (interval < minIntervalSec)
            return (null, $"Your plan checks at most every {minIntervalSec} seconds. Upgrade for faster checks.");
        if (interval > 86400) return (null, "Interval must be at most one day.");
        var target = input.Target?.Trim() ?? "";
        int? port = null;
        if (kind == MonitorKind.Http)
        {
            if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) ||
                uri.Scheme is not ("http" or "https") || uri.UserInfo.Length > 0)
                return (null, "Target must be an http(s) URL without credentials.");
            if (await MonitorService.ValidatePublicHostAsync(uri.Host, ct) is { } error)
                return (null, error);
        }
        else if (kind == MonitorKind.Tcp)
        {
            if (target.Length is < 1 or > 253 || target.Contains('/') || target.Contains(':'))
                return (null, "Target must be a host name or IP address.");
            port = input.Port ?? 443;
            if (port is < 1 or > 65535) return (null, "Port must be between 1 and 65535.");
            if (await MonitorService.ValidatePublicHostAsync(target, ct) is { } error)
                return (null, error);
        }
        return (new UptimeMonitor
        {
            OrganizationId = organizationId,
            Name = name,
            Kind = kind,
            Target = kind == MonitorKind.Heartbeat ? "" : target,
            Port = port,
            IntervalSec = interval,
            GraceSec = Math.Clamp(input.GraceSec ?? 300, 0, 86400),
            Enabled = input.Enabled ?? true,
            ShowOnStatusPage = input.ShowOnStatusPage ?? true,
            Keyword = string.IsNullOrWhiteSpace(input.Keyword) ? null : input.Keyword.Trim()[..Math.Min(200, input.Keyword.Trim().Length)],
            KeywordMustContain = input.KeywordMustContain ?? true,
            ResponseTimeThresholdMs = input.ResponseTimeThresholdMs is { } t ? Math.Clamp(t, 100, 60000) : null,
        }, null);
    }

    private static object ToDto(UptimeMonitor m, string? pingToken,
        double? uptimePct30d = null, object? days = null, object? recentLatencies = null,
        int checkLocations = 1) => new
    {
        id = m.Id, name = m.Name, kind = m.Kind.ToString().ToLowerInvariant(),
        target = m.Target, port = m.Port, intervalSec = m.IntervalSec, graceSec = m.GraceSec,
        enabled = m.Enabled, showOnStatusPage = m.ShowOnStatusPage,
        status = m.Status.ToString().ToLowerInvariant(),
        consecutiveFailures = m.ConsecutiveFailures,
        lastCheckedAt = m.LastCheckedAt, lastSuccessAt = m.LastSuccessAt,
        lastFailureAt = m.LastFailureAt, lastPingAt = m.LastPingAt,
        lastLatencyMs = m.LastLatencyMs, lastStatusCode = m.LastStatusCode, lastError = m.LastError,
        sslExpiresAt = m.SslExpiresAt, domainExpiresAt = m.DomainExpiresAt,
        keyword = m.Keyword, keywordMustContain = m.KeywordMustContain,
        responseTimeThresholdMs = m.ResponseTimeThresholdMs, pausedUntil = m.PausedUntil,
        pingUrl = pingToken is null ? null : $"/api/heartbeat/{pingToken}",
        uptimePct30d, days, recentLatencies, checkLocations,
    };

    private static void Audit(KellaDbContext db, Guid organizationId, string verb, Guid targetId) =>
        db.AuditLog.Add(new AuditEntry
        {
            OrganizationId = organizationId, ActorType = "user", ActorId = "dashboard",
            Verb = verb, Target = $"monitor:{targetId}",
        });
}
