using System.Text.Json;
using Kella.Core.Domain;

namespace Kella.Infrastructure.Reports;

public sealed record SummarySchedule(bool Daily, bool Weekly, TimeOnly SendAt, Guid[] Recipients, bool IncludeAi)
{
    public const string SettingsKey = "reportSummary";
    public static SummarySchedule Disabled => new(false, false, new TimeOnly(9, 0), [], false);

    public static SummarySchedule Read(Organization org) => org.Settings.TryGetValue(SettingsKey, out var json)
        ? JsonSerializer.Deserialize<SummarySchedule>(json) ?? Disabled : Disabled;

    public IEnumerable<SummaryPeriod> Due(DateTimeOffset now, TimeZoneInfo zone)
    {
        var local = TimeZoneInfo.ConvertTime(now, zone);
        if (TimeOnly.FromDateTime(local.DateTime) < SendAt) yield break;
        var day = DateOnly.FromDateTime(local.DateTime);
        if (Daily) yield return Period("daily", day.AddDays(-1), day);
        if (Weekly)
        {
            var monday = day.AddDays(-(((int)day.DayOfWeek + 6) % 7));
            yield return Period("weekly", monday.AddDays(-7), monday);
        }

        SummaryPeriod Period(string kind, DateOnly from, DateOnly to) => new(
            $"{kind}:{from:yyyy-MM-dd}", LocalMidnight(from, zone), LocalMidnight(to, zone));
    }

    private static DateTimeOffset LocalMidnight(DateOnly day, TimeZoneInfo zone)
    {
        var midnight = day.ToDateTime(TimeOnly.MinValue);
        while (zone.IsInvalidTime(midnight)) midnight = midnight.AddMinutes(1);
        var offset = zone.IsAmbiguousTime(midnight) ? zone.GetAmbiguousTimeOffsets(midnight).Max() : zone.GetUtcOffset(midnight);
        return new DateTimeOffset(midnight, offset).ToUniversalTime();
    }
}

public sealed record SummaryPeriod(string Key, DateTimeOffset From, DateTimeOffset To);
