using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;

namespace Kella.Infrastructure.Alerting;

/// <summary>Meghly Voice POST /v1/calls; contract verified against the provider's source.</summary>
public sealed class MeghlyVoiceNotification(NotificationOptions options, NotificationHttpClient client) : INotificationTransport
{
    public AlertChannelKind Kind => AlertChannelKind.Voice;
    private string Value(string name) => options.Value("Voice:Meghly:" + name);
    private bool Endpoint(out Uri? uri) => Uri.TryCreate(Value("BaseUrl"), UriKind.Absolute, out uri) &&
        uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0;
    public bool Configured => Endpoint(out _) && Guid.TryParse(Value("AgentId"), out var agent) && agent != Guid.Empty &&
        Guid.TryParse(Value("OrganizationId"), out var organization) && organization != Guid.Empty &&
        Value("ApiKey") is { Length: > 16 and <= 4096 } key && key.All(c => c is >= '!' and <= '~');

    public async Task<string?> DeliverAsync(User user, AlertMessage message, CancellationToken ct)
    {
        var test = message.DeliveryId is null && message.IncidentId == Guid.Empty;
        if (!Configured || user.OrganizationId != Guid.Parse(Value("OrganizationId")) ||
            !NotificationOptions.ValidPhone(user.Phone) || !test &&
            (message.OrganizationId != user.OrganizationId || message.DeliveryId is null || message.Severity < Severity.Critical))
            throw new InvalidOperationException("Meghly Voice is not configured for this critical alert recipient.");
        Endpoint(out var endpoint);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        ct = timeout.Token;
        var identity = $"kella:{user.OrganizationId:N}:{message.DeliveryId ?? Guid.NewGuid():N}";
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint!.AbsoluteUri.TrimEnd('/') + "/v1/calls");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Value("ApiKey"));
        request.Content = JsonContent.Create(new
        {
            agentId = Guid.Parse(Value("AgentId")), to = user.Phone, idempotencyKey = identity,
            variables = new Dictionary<string, string>
            {
                ["incident_number"] = message.IncidentNumber.ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["severity"] = test ? "Test" : message.Severity.ToString(),
                ["alert_message"] = test ? "This is a Kella alert configuration test." :
                    $"Kella {message.Severity} alert. Incident {message.IncidentNumber}. Please check your Kella dashboard.",
            },
        });
        using var response = await client.SendHeadersAsync(request, ct);
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var buffer = new MemoryStream();
        var chunk = new byte[4096];
        int size;
        while ((size = await stream.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + size > 65536) throw new HttpRequestException("Voice acknowledgement exceeded its limit.");
            buffer.Write(chunk, 0, size);
        }
        Guid callId;
        string? callState;
        try
        {
            using var document = JsonDocument.Parse(buffer.ToArray());
            var root = document.RootElement;
            if (!root.TryGetProperty("id", out var id) || !id.TryGetGuid(out var call) || call == Guid.Empty ||
                !root.TryGetProperty("state", out var state) || state.ValueKind != JsonValueKind.String)
                throw new JsonException();
            callId = call;
            callState = state.GetString();
            if (string.IsNullOrWhiteSpace(callState)) throw new JsonException();
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
        {
            // A request may have been accepted: preserve the dispatcher's uncertain outcome,
            // rather than automatically creating a second billable call.
            throw new HttpRequestException("Voice acknowledgement was invalid.", ex);
        }
        if (new[] { "Rejected", "Failed", "Canceled", "Cancelled", "Busy", "NoAnswer" }.Contains(callState, StringComparer.OrdinalIgnoreCase))
            throw new InvalidOperationException("Meghly Voice refused or could not complete the call.");
        return callId.ToString("D");
    }
}
