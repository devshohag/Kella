using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Kella.Core.Domain;
using Microsoft.Extensions.Configuration;

namespace Kella.Infrastructure.Ai;

public sealed partial record AiProviderSettings(bool Enabled, string Provider, string Model, string? EncryptedKey = null, string? BaseUrl = null)
{
    public const string SettingsKey = "aiProvider";

    public static IReadOnlyDictionary<string, string> Models { get; } = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["openai"] = "gpt-5-mini",
        ["anthropic"] = "claude-haiku-5-5",
        ["gemini"] = "gemini-3.1-flash-lite",
        ["openrouter"] = "openai/gpt-5-mini",
        ["custom"] = "gpt-5-mini",
        ["ollama"] = "gemma3:4b",
    };

    public static AiProviderSettings Read(Organization organization) =>
        organization.Settings.TryGetValue(SettingsKey, out var value)
            ? JsonSerializer.Deserialize<AiProviderSettings>(value) ?? Disabled
            : Disabled;

    public static AiProviderSettings Disabled => new(false, "ollama", Models["ollama"]);

    // OpenRouter/custom model ids may contain one vendor slash, e.g. openai/gpt-5-mini.
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}(/[A-Za-z0-9][A-Za-z0-9_.:-]{0,95})?$", RegexOptions.CultureInvariant)]
    private static partial Regex ModelName();

    public static bool IsValid(string provider, string? model, string? baseUrl = null) =>
        Models.ContainsKey(provider) && model is not null && ModelName().IsMatch(model) &&
        (provider == "ollama" || !model.Contains(':')) &&
        (provider != "custom" || IsValidBaseUrl(baseUrl));

    /// <summary>Custom OpenAI-compatible endpoints must be plain HTTPS origins
    /// (SSRF guard: no credentials, query or fragment; path prefix allowed).</summary>
    public static bool IsValidBaseUrl(string? baseUrl) =>
        Uri.TryCreate(baseUrl, UriKind.Absolute, out var uri) &&
        uri.Scheme == "https" && uri.UserInfo.Length == 0 &&
        uri.Query.Length == 0 && uri.Fragment.Length == 0 && uri.Host.Length > 0;
}

public sealed class AiKeyCipher(IConfiguration config)
{
    private const int NonceLength = 12;
    private const int TagLength = 16;

    public bool Configured
    {
        get
        {
            var valid = TryKey(out var key);
            CryptographicOperations.ZeroMemory(key);
            return valid;
        }
    }

    public string Encrypt(Guid organization, string provider, string secret)
    {
        if (!TryKey(out var key)) throw new InvalidOperationException("AI key encryption is unavailable.");
        var plain = Encoding.UTF8.GetBytes(secret);
        try
        {
            using var aes = new AesGcm(key, TagLength);
            var output = new byte[NonceLength + TagLength + plain.Length];
            RandomNumberGenerator.Fill(output.AsSpan(0, NonceLength));
            aes.Encrypt(output.AsSpan(0, NonceLength), plain, output.AsSpan(NonceLength + TagLength),
                output.AsSpan(NonceLength, TagLength), Scope(organization, provider));
            return Convert.ToBase64String(output);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public string? Decrypt(Guid organization, string provider, string envelope)
    {
        if (envelope.Length > 6000 || !TryKey(out var key)) return null;
        byte[]? plain = null;
        try
        {
            var input = Convert.FromBase64String(envelope);
            if (input.Length <= NonceLength + TagLength) return null;
            plain = new byte[input.Length - NonceLength - TagLength];
            using var aes = new AesGcm(key, TagLength);
            aes.Decrypt(input.AsSpan(0, NonceLength), input.AsSpan(NonceLength + TagLength),
                input.AsSpan(NonceLength, TagLength), plain, Scope(organization, provider));
            return Encoding.UTF8.GetString(plain);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException) { return null; }
        finally
        {
            if (plain is not null) CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private bool TryKey(out byte[] key)
    {
        key = new byte[32];
        if (Convert.TryFromBase64String(config["Kella:Ai:KeyEncryptionKey"] ?? "", key, out var size) && size == 32)
            return true;
        CryptographicOperations.ZeroMemory(key);
        return false;
    }

    private static byte[] Scope(Guid organization, string provider) =>
        Encoding.UTF8.GetBytes($"kella-ai-key-v1:{organization:D}:{provider}");
}
