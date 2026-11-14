using Kella.Core;

namespace Kella.Infrastructure.Pipeline;

/// <summary>Bounded per-organization cache and lookup budget for background enrichment.</summary>
public sealed class ThreatReputationCache(TimeProvider clock, int lookupsPerMinute = 30)
{
    private readonly record struct Key(Guid Organization, string Feed, ThreatIndicator Indicator);
    private readonly record struct Budget(DateTimeOffset Until, int Used);
    private readonly Dictionary<Key, ThreatReputation> _entries = [];
    private readonly Dictionary<Guid, Budget> _budgets = [];
    private readonly object _gate = new();
    private const int Capacity = 4096;

    public async Task<ThreatReputation> LookupAsync(Guid organization, IThreatFeed feed, ThreatIndicator indicator, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var key = new Key(organization, feed.Source, indicator);
        var now = clock.GetUtcNow();
        lock (_gate)
        {
            if (_entries.TryGetValue(key, out var cached) && cached.ExpiresAt > now)
                return cached;
            if (!_budgets.TryGetValue(organization, out var budget) || budget.Until <= now)
            {
                if (_budgets.Count >= Capacity)
                {
                    foreach (var expired in _budgets.Where(pair => pair.Value.Until <= now).Select(pair => pair.Key).ToArray())
                        _budgets.Remove(expired);
                    if (_budgets.Count >= Capacity && !_budgets.ContainsKey(organization)) return Unavailable(feed.Source, now);
                }
                budget = new Budget(now.AddMinutes(1), 0);
            }
            if (budget.Used >= lookupsPerMinute) return Unavailable(feed.Source, now);
            _budgets[organization] = budget with { Used = budget.Used + 1 };
        }

        ThreatReputation result;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        try { result = await feed.LookupAsync(indicator, deadline.Token); }
        catch (Exception ex) when (!ct.IsCancellationRequested &&
            ex is (HttpRequestException or OperationCanceledException or System.Text.Json.JsonException or IOException))
        {
            result = Unavailable(feed.Source, clock.GetUtcNow());
        }
        ct.ThrowIfCancellationRequested();
        now = clock.GetUtcNow();
        if (result.Source != feed.Source || result.ExpiresAt <= now || result.CheckedAt > now ||
            result.Confidence is < 0 or > 100 || !Enum.IsDefined(result.Verdict))
            result = Unavailable(feed.Source, now);
        if (result.ExpiresAt > now.AddHours(24)) result = result with { ExpiresAt = now.AddHours(24) };
        lock (_gate)
        {
            if (_entries.Count >= Capacity && !_entries.ContainsKey(key))
                _entries.Remove(_entries.MinBy(pair => pair.Value.ExpiresAt).Key);
            _entries[key] = result;
        }
        return result;
    }

    private static ThreatReputation Unavailable(string source, DateTimeOffset now) =>
        new(source, ReputationVerdict.Unavailable, now, null, now.AddSeconds(30));
}
