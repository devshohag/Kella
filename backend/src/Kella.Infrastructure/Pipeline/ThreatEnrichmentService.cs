using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Pipeline;

public sealed class ThreatEnrichmentService(IServiceScopeFactory scopes, IEnumerable<IThreatFeed> feeds,
    ThreatReputationCache cache, TimeProvider clock, ILogger<ThreatEnrichmentService> log) : BackgroundService
{
    public const string EvidenceKey = "threatReputation";
    private static readonly (IndicatorKind Kind, string Key)[] IndicatorFields =
        [(IndicatorKind.Ip, "sourceIp"), (IndicatorKind.Domain, "domain"), (IndicatorKind.Sha256, "sha256")];
    private readonly IThreatFeed[] _feeds = feeds.ToArray();

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30), clock);
        while (await timer.WaitForNextTickAsync(ct))
        {
            try { await EnrichAsync(ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogWarning(ex, "Threat enrichment failed"); }
        }
    }

    public async Task EnrichAsync(CancellationToken ct)
    {
        if (_feeds.Length == 0) return;
        using var discovery = scopes.CreateScope();
        var organizations = await discovery.ServiceProvider.GetRequiredService<KellaDbContext>().Organizations
            .Where(o => o.DisabledAt == null).Select(o => o.Id).ToListAsync(ct);
        var now = clock.GetUtcNow();
        var cutoff = now.AddDays(-1);
        foreach (var organization in organizations)
        {
            using var scope = scopes.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organization);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var findings = await db.Findings.Where(f => f.IncidentId != null && f.LastSeen >= cutoff &&
                (f.ReputationCheckDueAt == null || f.ReputationCheckDueAt <= now))
                .OrderBy(f => f.ReputationCheckDueAt ?? f.CreatedAt).ThenBy(f => f.Id).Take(12).ToListAsync(ct);
            foreach (var finding in findings)
            {
                var evidence = new List<IndicatorEvidence>();
                foreach (var indicator in Indicators(finding))
                    foreach (var feed in _feeds)
                        evidence.Add(new(indicator, await cache.LookupAsync(organization, feed, indicator, ct)));
                if (evidence.Count > 0)
                    finding.Evidence[EvidenceKey] = JsonSerializer.Serialize(evidence, JsonSerializerOptions.Web);
                finding.ReputationCheckDueAt = evidence.Count == 0 ? now.AddDays(1) :
                    evidence.Min(e => e.Reputation.ExpiresAt);
                await db.SaveChangesAsync(ct);
            }
        }
    }

    private static IEnumerable<ThreatIndicator> Indicators(Finding finding)
    {
        foreach (var (kind, key) in IndicatorFields)
            if (ThreatIndicator.Parse(kind, finding.Evidence.GetValueOrDefault(key)) is { } indicator)
                yield return indicator;
    }

    private sealed record IndicatorEvidence(ThreatIndicator Indicator, ThreatReputation Reputation);
}
