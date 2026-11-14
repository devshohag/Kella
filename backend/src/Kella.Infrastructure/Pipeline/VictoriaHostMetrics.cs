using System.Text;
using System.Text.Json;
using Kella.Core.Domain;
using Kella.Core.Events;

namespace Kella.Infrastructure.Pipeline;

/// <summary>Projects a durable heartbeat onto fixed VictoriaMetrics series.</summary>
public sealed class VictoriaHostMetrics(HttpClient client) : IDisposable
{
    public void Dispose() => client.Dispose();

    public async Task WriteAsync(KellaEvent heartbeat, CancellationToken ct)
    {
        var metrics = HostMetrics.FromHeartbeat(heartbeat);
        var series = new (string Name, double? Value)[]
        {
            ("kella_host_cpu_pct", metrics.CpuPct),
            ("kella_host_memory_pct", metrics.MemPct),
            ("kella_host_disk_pct", metrics.DiskPct),
            ("kella_host_load1", metrics.Load1),
            ("kella_host_uptime_seconds", metrics.UptimeSec),
        };
        var body = new StringBuilder();
        foreach (var (name, value) in series)
        {
            if (value is null) continue;
            body.AppendLine(JsonSerializer.Serialize(new
            {
                metric = new Dictionary<string, string>
                {
                    ["__name__"] = name,
                    ["organization_id"] = heartbeat.OrganizationId.ToString("N"),
                    ["server_id"] = heartbeat.ServerId.ToString("N"),
                },
                values = new[] { value.Value },
                timestamps = new[] { metrics.Ts.ToUnixTimeMilliseconds() },
            }));
        }
        if (body.Length == 0) return;

        using var content = new StringContent(body.ToString(), Encoding.UTF8, "application/x-ndjson");
        using var request = new HttpRequestMessage(HttpMethod.Post, "api/v1/import") { Content = content };
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        response.EnsureSuccessStatusCode();
    }
}
