using Kella.Core.Domain;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

/// <summary>One named line or bar group of an hourly chart: 24 counts, oldest hour first.</summary>
public sealed record HourlySeries(string Key, string Label, int[] Counts);

/// <summary>Event counts per UTC hour for the last 24 hours, including the current hour.</summary>
public sealed record HourlyActivityDto(DateTimeOffset Start, IReadOnlyList<HourlySeries> Series);

public sealed record HourlySeriesDefinition(string Key, string Label, IReadOnlyCollection<string>? Types);

public static class HourlyActivity
{
    public const int Hours = 24;

    public static DateTimeOffset WindowStart(DateTimeOffset now)
    {
        var utc = now.ToUniversalTime();
        return new DateTimeOffset(utc.Year, utc.Month, utc.Day, utc.Hour, 0, 0, TimeSpan.Zero).AddHours(-(Hours - 1));
    }

    /// <summary>
    /// Counts the already scoped events into hourly buckets. A series with null types counts every event.
    /// Only the timestamp and type are read, so the full window is counted rather than a recent sample.
    /// </summary>
    public static async Task<HourlyActivityDto> BuildAsync(IQueryable<KellaEvent> events,
        IReadOnlyList<HourlySeriesDefinition> series, DateTimeOffset now, CancellationToken ct)
    {
        var start = WindowStart(now);
        var query = events.Where(e => e.Ts >= start);
        if (series.All(s => s.Types is not null))
        {
            var types = series.SelectMany(s => s.Types!).Distinct().ToList();
            query = query.Where(e => types.Contains(e.Type));
        }
        var rows = await query.Select(e => new { e.Ts, e.Type }).ToListAsync(ct);
        var result = series.Select(s => new HourlySeries(s.Key, s.Label, new int[Hours])).ToList();
        foreach (var row in rows)
        {
            var hour = (int)Math.Floor((row.Ts.ToUniversalTime() - start).TotalHours);
            if (hour is < 0 or >= Hours) continue;
            for (var i = 0; i < series.Count; i++)
                if (series[i].Types is null || series[i].Types!.Contains(row.Type))
                    result[i].Counts[hour]++;
        }
        return new HourlyActivityDto(start, result);
    }
}
