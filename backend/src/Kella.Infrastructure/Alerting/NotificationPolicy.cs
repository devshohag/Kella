using System.Text.Json;
using Kella.Core.Domain;

namespace Kella.Infrastructure.Alerting;

public sealed record NotificationPolicy(string TimeZone, TimeOnly? QuietStart, TimeOnly? QuietEnd,
    Guid[] Primary, Guid[] Backup, int EscalationMinutes)
{
    public const string SettingsKey = "notificationPolicy";
    public static NotificationPolicy Default => new("UTC", null, null, [], [], 10);

    public static NotificationPolicy Read(Dictionary<string, string> settings) =>
        settings.TryGetValue(SettingsKey, out var value)
            ? JsonSerializer.Deserialize<NotificationPolicy>(value) ?? Default
            : Default;

    public bool IsValid() => !string.IsNullOrWhiteSpace(TimeZone) &&
        TimeZoneInfo.TryFindSystemTimeZoneById(TimeZone, out _) &&
        (QuietStart.HasValue == QuietEnd.HasValue) && (!QuietStart.HasValue || QuietStart != QuietEnd) &&
        Primary is { Length: <= 30 } && Backup is { Length: <= 30 } &&
        Primary.Distinct().Count() == Primary.Length && Backup.Distinct().Count() == Backup.Length &&
        !Primary.Intersect(Backup).Any() && EscalationMinutes is >= 1 and <= 1440;

    public DateTimeOffset NextAllowed(DateTimeOffset now, Severity severity)
    {
        if (severity >= Severity.Critical || QuietStart is not TimeOnly start || QuietEnd is not TimeOnly end)
            return now;
        var zone = TimeZoneInfo.FindSystemTimeZoneById(TimeZone);
        bool Quiet(DateTimeOffset instant)
        {
            var local = TimeOnly.FromDateTime(TimeZoneInfo.ConvertTime(instant, zone).DateTime);
            return start < end ? local >= start && local < end : local >= start || local < end;
        }

        var candidate = now;
        while (Quiet(candidate) && candidate < now.AddHours(26))
            candidate = candidate.AddMinutes(1);
        return candidate;
    }
}
