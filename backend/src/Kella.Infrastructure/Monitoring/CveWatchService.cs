using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Monitoring;

/// <summary>
/// CVE Watch: matches each server's key package versions (agent software
/// snapshot) against the CISA Known Exploited Vulnerabilities catalog.
/// Config: <c>Kella:CveWatch:Enabled</c> (default on),
/// <c>Kella:CveWatch:FeedUrl</c> (default CISA KEV JSON),
/// <c>Kella:CveWatch:FetchIntervalHours</c> (default 12),
/// <c>Kella:CveWatch:CachePath</c> (file cache, fail-soft offline),
/// <c>Kella:CveWatch:MaxAgeDays</c> (default 730).
/// New exposure → incident + alert (deduped per server+CVE); exposure gone
/// (package updated/removed) → incident resolved.
/// </summary>
public sealed class CveWatchService(
    IServiceScopeFactory scopes,
    ILogger<CveWatchService> log,
    IConfiguration? configuration = null,
    HttpClient? http = null) : BackgroundService
{
    public const string DefaultFeedUrl =
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

    private readonly bool _enabled =
        !bool.TryParse(configuration?["Kella:CveWatch:Enabled"], out var enabled) || enabled;
    private readonly string _feedUrl =
        configuration?["Kella:CveWatch:FeedUrl"] is { Length: > 0 } url ? url : DefaultFeedUrl;
    private readonly TimeSpan _interval = TimeSpan.FromHours(
        int.TryParse(configuration?["Kella:CveWatch:FetchIntervalHours"], out var hours)
            ? Math.Clamp(hours, 1, 168) : 12);
    private readonly string _cachePath =
        configuration?["Kella:CveWatch:CachePath"] is { Length: > 0 } path
            ? path : Path.Combine(Path.GetTempPath(), "kella-kev-catalog.json");
    private readonly int _maxAgeDays =
        int.TryParse(configuration?["Kella:CveWatch:MaxAgeDays"], out var days)
            ? Math.Clamp(days, 30, 3650) : 730;
    private readonly HttpClient _http = http ?? new HttpClient(
        new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(30) };

    private IReadOnlyList<CveWatch.KevEntry>? _catalog;
    private DateTimeOffset _catalogFetchedAt = DateTimeOffset.MinValue;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        if (!_enabled) return;
        while (!ct.IsCancellationRequested)
        {
            try { await RunOnceAsync(DateTimeOffset.UtcNow, ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            { log.LogError(ex, "CVE Watch loop encountered an error"); }
            try { await Task.Delay(_interval, ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    public async Task RunOnceAsync(DateTimeOffset now, CancellationToken ct = default)
    {
        var catalog = await LoadCatalogAsync(now, ct);
        if (catalog is null || catalog.Count == 0) return; // fail-soft: keep last state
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
            var servers = await db.Servers.Where(s => s.SoftwareCheckedAt != null).ToListAsync(ct);
            foreach (var server in servers)
                await ApplyToServerAsync(scope, db, server, catalog, now, ct);
        }
    }

    public sealed record StoredExposure(string CveId, string Package, string Version, string Confidence,
        string Title, string DateAdded, bool Ransomware, Guid? IncidentId);

    /// <summary>Diffs fresh matches against stored state; opens/resolves incidents. Returns new incidents.</summary>
    public async Task<IReadOnlyList<Incident>> ApplyToServerAsync(IServiceScope scope, KellaDbContext db,
        Server server, IReadOnlyList<CveWatch.KevEntry> catalog, DateTimeOffset now, CancellationToken ct)
    {
        var packages = CveWatch.ParseSoftwareSnapshot(server.SoftwareJson);
        var fresh = CveWatch.Match(packages, catalog, DateOnly.FromDateTime(now.UtcDateTime), _maxAgeDays);
        var stored = ParseStored(server.CveExposuresJson);
        var freshIds = fresh.Select(f => f.CveId).ToHashSet();
        var opened = new List<Incident>();
        var next = new List<StoredExposure>();

        foreach (var exposure in fresh)
        {
            var existing = stored.FirstOrDefault(s => s.CveId == exposure.CveId);
            if (existing is not null)
            {
                next.Add(existing with { Version = exposure.Version, Confidence = exposure.Confidence });
                continue;
            }
            var display = CveWatch.DisplayName(exposure.Package);
            var incident = new Incident
            {
                OrganizationId = server.OrganizationId,
                ServerId = server.Id,
                Type = "server",
                Subtype = "cve.exposed",
                Severity = exposure.Ransomware || exposure.Confidence == "version"
                    ? Severity.Critical : Severity.Warning,
                Title = $"{display} {exposure.Version} on {server.Name} matches {exposure.CveId}",
                Summary = $"{display} {exposure.Version} on {server.Name} matches {exposure.CveId} " +
                          $"({exposure.Title}), known to be exploited — update now. " +
                          (exposure.Confidence == "version"
                              ? "The catalog entry mentions this version line."
                              : "Product-level match: your distro may already have patched it; check for security updates."),
                OpenedAt = now,
            };
            db.Incidents.Add(incident);
            await IncidentNumberAllocator.SaveIncidentWithRetryAsync(db, incident, ct);
            db.Findings.Add(new Finding
            {
                OrganizationId = server.OrganizationId,
                RuleCode = "cve.exposed",
                ServerId = server.Id,
                Severity = incident.Severity,
                Title = incident.Title,
                Summary = incident.Summary,
                Evidence = new()
                {
                    ["cveId"] = exposure.CveId,
                    ["package"] = exposure.Package,
                    ["version"] = exposure.Version,
                    ["confidence"] = exposure.Confidence,
                    ["dateAdded"] = exposure.DateAdded.ToString("yyyy-MM-dd"),
                },
                FirstSeen = now, LastSeen = now, IncidentId = incident.Id,
            });
            next.Add(new StoredExposure(exposure.CveId, exposure.Package, exposure.Version,
                exposure.Confidence, exposure.Title, exposure.DateAdded.ToString("yyyy-MM-dd"),
                exposure.Ransomware, incident.Id));
            opened.Add(incident);
        }

        foreach (var gone in stored.Where(s => !freshIds.Contains(s.CveId) && s.IncidentId is not null))
        {
            var incident = await db.Incidents.FirstOrDefaultAsync(i => i.Id == gone.IncidentId, ct);
            if (incident is not null && incident.Status != IncidentStatus.Resolved)
            {
                incident.Status = IncidentStatus.Resolved;
                incident.ResolvedAt = now;
                incident.UpdatedAt = now;
            }
        }

        server.CveExposuresJson = JsonSerializer.Serialize(next, StoredJsonOptions);
        server.CveCheckedAt = now;
        server.UpdatedAt = now;
        await db.SaveChangesAsync(ct);

        foreach (var incident in opened)
        {
            try { await scope.ServiceProvider.GetRequiredService<IAlertRouter>().RouteAsync(incident, ct); }
            catch (Exception ex) { log.LogError(ex, "Failed to route CVE alert for {Cve}", incident.Title); }
        }
        return opened;
    }

    private static readonly JsonSerializerOptions StoredJsonOptions = new()
    { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    public static IReadOnlyList<StoredExposure> ParseStored(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try
        {
            return JsonSerializer.Deserialize<List<StoredExposure>>(json, StoredJsonOptions) ?? [];
        }
        catch (JsonException) { return []; }
    }

    /// <summary>Fresh fetch → memory + file cache; on failure, last cached catalog (fail-soft).</summary>
    public async Task<IReadOnlyList<CveWatch.KevEntry>?> LoadCatalogAsync(DateTimeOffset now, CancellationToken ct)
    {
        if (_catalog is not null && now - _catalogFetchedAt < _interval) return _catalog;
        try
        {
            using var response = await _http.GetAsync(_feedUrl, ct);
            if (response.IsSuccessStatusCode)
            {
                var json = await response.Content.ReadAsStringAsync(ct);
                var parsed = CveWatch.ParseKevCatalog(json);
                if (parsed.Count > 0)
                {
                    _catalog = parsed;
                    _catalogFetchedAt = now;
                    try { await File.WriteAllTextAsync(_cachePath, json, ct); }
                    catch (Exception ex) { log.LogWarning(ex, "CVE Watch cache write failed"); }
                    return _catalog;
                }
            }
            log.LogWarning("CVE Watch feed fetch failed: {Status}", response.StatusCode);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            log.LogWarning("CVE Watch feed fetch failed: {Error}", ex.Message);
        }
        if (_catalog is not null) return _catalog;
        try
        {
            if (File.Exists(_cachePath))
            {
                var cached = CveWatch.ParseKevCatalog(await File.ReadAllTextAsync(_cachePath, ct));
                if (cached.Count > 0)
                {
                    _catalog = cached;
                    _catalogFetchedAt = now;
                    return _catalog;
                }
            }
        }
        catch (Exception ex) { log.LogWarning(ex, "CVE Watch cache read failed"); }
        return null;
    }
}
