using System.Globalization;
using Kella.Core.Domain;

namespace Kella.Core.Events;

public sealed record HostMetrics(DateTimeOffset Ts, double? CpuPct, double? MemPct, double? DiskPct, double? Load1, double? UptimeSec)
{
    public static HostMetrics FromHeartbeat(KellaEvent heartbeat) => new(
        heartbeat.Ts,
        Read(heartbeat.Attrs, "cpuPct", 100),
        Read(heartbeat.Attrs, "memPct", 100),
        Read(heartbeat.Attrs, "diskPct", 100),
        Read(heartbeat.Attrs, "load1", double.MaxValue),
        Read(heartbeat.Attrs, "uptimeSec", double.MaxValue));

    private static double? Read(Dictionary<string, string> attrs, string key, double max) =>
        attrs.TryGetValue(key, out var raw) &&
        double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var value) &&
        value >= 0 && value <= max ? value : null;
}
