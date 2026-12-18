using System.Text.Json;
using Kella.Infrastructure;
using Kella.Infrastructure.Ai;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public static class AiSettingsEndpoints
{
    public sealed record SettingsInput(bool Enabled, string Provider, string? Model, string? ApiKey, bool ClearApiKey, string? BaseUrl = null);

    public static void MapAiSettingsEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/settings/ai").RequireAuthorization()
            .AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();
        group.MapGet("", async (OrgContext org, KellaDbContext db, AiKeyCipher cipher, CancellationToken ct) =>
        {
            var organization = await db.Organizations.AsNoTracking().SingleOrDefaultAsync(o => o.Id == org.OrganizationId, ct);
            if (organization is null) return Results.NotFound();
            var settings = AiProviderSettings.Read(organization);
            // The stored key is never returned; the UI only learns whether one exists.
            return Results.Ok(new { settings.Enabled, settings.Provider, settings.Model, settings.BaseUrl,
                hasKey = settings.EncryptedKey is not null, credentialStorageReady = cipher.Configured, models = AiProviderSettings.Models });
        });
        group.MapPut("", UpdateAsync);
        group.MapPost("/test", TestAsync).RequireRateLimiting("analysis");
    }

    private static async Task<IResult> UpdateAsync(SettingsInput input, HttpContext http, OrgContext org, KellaDbContext db,
        AiKeyCipher cipher, AiProviderFactory factory, CancellationToken ct)
    {
        var provider = input.Provider?.Trim().ToLowerInvariant() ?? "";
        var model = string.IsNullOrWhiteSpace(input.Model) ? AiProviderSettings.Models.GetValueOrDefault(provider) : input.Model.Trim();
        var baseUrl = provider == "custom" ? input.BaseUrl?.Trim() : null;
        if (!AiProviderSettings.IsValid(provider, model, baseUrl) || (input.ClearApiKey && input.ApiKey is not null) ||
            (input.ApiKey is not null && (provider == "ollama" || input.ApiKey.Length is < 1 or > 4096 ||
                input.ApiKey.Any(c => c is < '!' or > '~'))))
            return Results.BadRequest();
        var organization = await db.Organizations.SingleOrDefaultAsync(o => o.Id == org.OrganizationId, ct);
        if (organization is null) return Results.NotFound();
        var previous = AiProviderSettings.Read(organization);
        var encrypted = provider == previous.Provider && !input.ClearApiKey ? previous.EncryptedKey : null;
        if (input.ApiKey is not null)
        {
            if (!cipher.Configured) return Results.Problem("AI credential encryption is unavailable.", statusCode: 503);
            encrypted = cipher.Encrypt(organization.Id, provider, input.ApiKey);
        }
        var settings = new AiProviderSettings(input.Enabled, provider, model!, encrypted, baseUrl);
        if (settings.Enabled && factory.Create(organization, settings) is null)
            return Results.Problem("Configure this provider before enabling AI analysis.", statusCode: 400);
        organization.Settings[AiProviderSettings.SettingsKey] = JsonSerializer.Serialize(settings);
        TenantEndpoints.Audit(db, organization.Id, http, "ai.settings_updated", $"organization:{organization.Id}");
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
        return Results.NoContent();
    }

    // Sends one tiny prompt with the saved key so the owner can verify their
    // provider choice before relying on explanations. Costs the owner a
    // fraction of a cent on their own provider account; nothing is stored.
    private static async Task<IResult> TestAsync(OrgContext org, KellaDbContext db,
        AiProviderFactory factory, CancellationToken ct)
    {
        var organization = await db.Organizations.AsNoTracking().SingleOrDefaultAsync(o => o.Id == org.OrganizationId, ct);
        if (organization is null) return Results.NotFound();
        var settings = AiProviderSettings.Read(organization);
        var provider = factory.Create(organization, settings with { Enabled = true });
        if (provider is null)
            return Results.Problem("Save a provider and API key first, then test the connection.", statusCode: 400);
        try
        {
            var reply = await provider.CompleteTextAsync(
                "Reply with exactly: OK", "Connection test from Kella.", ct);
            return Results.Ok(new { ok = true, provider = settings.Provider, model = settings.Model,
                reply = reply.Length > 80 ? reply[..80] : reply });
        }
        catch (AiProviderException)
        {
            return Results.Problem("The provider rejected the request. Check the API key, model name and account balance.", statusCode: 502);
        }
    }
}
