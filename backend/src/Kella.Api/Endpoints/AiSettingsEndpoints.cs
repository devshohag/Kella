using System.Text.Json;
using Kella.Infrastructure;
using Kella.Infrastructure.Ai;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public static class AiSettingsEndpoints
{
    public sealed record SettingsInput(bool Enabled, string Provider, string? Model, string? ApiKey, bool ClearApiKey);

    public static void MapAiSettingsEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/settings/ai").RequireAuthorization()
            .AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();
        group.MapGet("", async (OrgContext org, KellaDbContext db, AiKeyCipher cipher, CancellationToken ct) =>
        {
            var organization = await db.Organizations.AsNoTracking().SingleOrDefaultAsync(o => o.Id == org.OrganizationId, ct);
            if (organization is null) return Results.NotFound();
            var settings = AiProviderSettings.Read(organization);
            return Results.Ok(new { settings.Enabled, settings.Provider, settings.Model,
                hasKey = settings.EncryptedKey is not null, credentialStorageReady = cipher.Configured, models = AiProviderSettings.Models });
        });
        group.MapPut("", UpdateAsync);
    }

    private static async Task<IResult> UpdateAsync(SettingsInput input, HttpContext http, OrgContext org, KellaDbContext db,
        AiKeyCipher cipher, AiProviderFactory factory, CancellationToken ct)
    {
        var provider = input.Provider?.Trim().ToLowerInvariant() ?? "";
        var model = string.IsNullOrWhiteSpace(input.Model) ? AiProviderSettings.Models.GetValueOrDefault(provider) : input.Model.Trim();
        if (!AiProviderSettings.IsValid(provider, model) || (input.ClearApiKey && input.ApiKey is not null) ||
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
        var settings = new AiProviderSettings(input.Enabled, provider, model!, encrypted);
        if (settings.Enabled && factory.Create(organization, settings) is null)
            return Results.Problem("Configure this provider before enabling AI analysis.", statusCode: 400);
        organization.Settings[AiProviderSettings.SettingsKey] = JsonSerializer.Serialize(settings);
        TenantEndpoints.Audit(db, organization.Id, http, "ai.settings_updated", $"organization:{organization.Id}");
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
        return Results.NoContent();
    }
}
