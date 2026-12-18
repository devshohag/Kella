using System.Net.Http.Headers;
using System.Text.Json;

namespace Kella.Infrastructure.Licensing;

public interface IAppSumoOAuthClient
{
    /// <summary>Exchanges an authorization code for the buyer's license key. Null on any failure.</summary>
    Task<Guid?> LicenseKeyForCodeAsync(string code, CancellationToken ct = default);
}

/// <summary>AppSumo OpenID code exchange (lite plan §5.2). Credentials come from configuration only.</summary>
public sealed class AppSumoOAuthClient(AppSumoOptions options, HttpMessageHandler handler) : IAppSumoOAuthClient
{
    public async Task<Guid?> LicenseKeyForCodeAsync(string code, CancellationToken ct = default)
    {
        if (!options.OAuthConfigured || string.IsNullOrWhiteSpace(code)) return null;
        try { return await ExchangeAsync(code, ct); }
        // Network failure / timeout talking to AppSumo must fail the login
        // gracefully (redirect to /login?appsumo=failed), never a 500.
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { return null; }
    }

    private async Task<Guid?> ExchangeAsync(string code, CancellationToken ct)
    {
        using var http = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(15) };
        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, $"{options.BaseUrl}/openid/token/")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = options.ClientId,
                ["client_secret"] = options.ClientSecret,
                ["code"] = code,
                ["redirect_uri"] = options.RedirectUri,
                ["grant_type"] = "authorization_code",
            }),
        };
        using var tokenResponse = await http.SendAsync(tokenRequest, ct);
        if (!tokenResponse.IsSuccessStatusCode) return null;
        var accessToken = await ReadStringAsync(tokenResponse, "access_token", ct);
        if (accessToken is null) return null;

        using var licenseRequest = new HttpRequestMessage(HttpMethod.Get,
            $"{options.BaseUrl}/openid/license_key/?access_token={Uri.EscapeDataString(accessToken)}");
        licenseRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        using var licenseResponse = await http.SendAsync(licenseRequest, ct);
        if (!licenseResponse.IsSuccessStatusCode) return null;
        var licenseKey = await ReadStringAsync(licenseResponse, "license_key", ct);
        return Guid.TryParse(licenseKey, out var key) ? key : null;
    }

    private static async Task<string?> ReadStringAsync(HttpResponseMessage response, string property, CancellationToken ct)
    {
        try
        {
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            return doc.RootElement.ValueKind == JsonValueKind.Object &&
                   doc.RootElement.TryGetProperty(property, out var el) && el.ValueKind == JsonValueKind.String
                ? el.GetString() : null;
        }
        catch (JsonException) { return null; }
    }
}
