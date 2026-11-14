using System.Net.Http.Json;
using System.Text.Json;
using Kella.Core;

namespace Kella.Infrastructure.Pipeline;

/// <summary>Queries an operator-configured reputation service using a fixed endpoint.</summary>
public sealed class HttpThreatFeed(HttpClient client, Uri endpoint, TimeProvider clock) : IThreatFeed, IDisposable
{
    public string Source => endpoint.IdnHost;

    public async Task<ThreatReputation> LookupAsync(ThreatIndicator indicator, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = JsonContent.Create(new { kind = indicator.Kind.ToString().ToLowerInvariant(), value = indicator.Value }),
        };
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        var buffer = new byte[4097];
        var size = await stream.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken: ct);
        if (size == buffer.Length) throw new JsonException("Reputation response exceeds the size limit.");
        var data = JsonSerializer.Deserialize<FeedResponse>(buffer.AsSpan(0, size), JsonSerializerOptions.Web)
            ?? throw new JsonException("Reputation response is empty.");
        var now = clock.GetUtcNow();
        var verdict = data.Verdict switch
        {
            "listed" => ReputationVerdict.Listed,
            "not-listed" => ReputationVerdict.NotListed,
            _ => ReputationVerdict.Unavailable,
        };
        if (verdict == ReputationVerdict.Unavailable || data.TtlSeconds is < 1 or > 86_400 ||
            data.Confidence is < 0 or > 100)
            return new(Source, ReputationVerdict.Unavailable, now, null, now.AddSeconds(30));
        return new(Source, verdict, now, data.Confidence, now.AddSeconds(data.TtlSeconds));
    }

    public void Dispose() => client.Dispose();

    private sealed record FeedResponse(string? Verdict, int? Confidence, int TtlSeconds);
}
