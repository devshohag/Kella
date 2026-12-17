namespace Kella.Api;

/// <summary>
/// Product edition (Lite step L1). One codebase, two editions: Full is the
/// complete platform; Lite is the AppSumo Linux server guard. Lite hides the
/// excluded endpoint groups with 404 so they cannot be reached at all.
/// </summary>
public enum KellaEdition { Full, Lite }

public sealed record EditionState(KellaEdition Value)
{
    public bool IsLite => Value == KellaEdition.Lite;
}

public static class Edition
{
    public const string ConfigKey = "Kella:Edition";

    public static KellaEdition Parse(IConfiguration config)
    {
        var value = config[ConfigKey];
        if (string.IsNullOrWhiteSpace(value) || value.Equals("Full", StringComparison.OrdinalIgnoreCase))
            return KellaEdition.Full;
        if (value.Equals("Lite", StringComparison.OrdinalIgnoreCase))
            return KellaEdition.Lite;
        throw new InvalidOperationException($"{ConfigKey} '{value}' is not a known edition. Use Full or Lite.");
    }

    private static readonly string[] LiteExcludedPrefixes =
    [
        "/api/guards/mail",          // Mail Guard
        "/api/guards/voice",         // Voice Guard
        "/api/guards/infrastructure",// Database / Docker / Kubernetes guards
        "/api/mail-security",        // mail filter workflow
        "/api/settings/ai",          // AI analyst settings
        "/api/graph",                // Risk Map
        "/api/settings/graph",       // Risk Map settings
        "/api/tenants",              // tenant/workspace management
        "/api/workspaces",
        "/api/hooks/whatsapp",       // per-message cost channel
    ];

    public static bool IsLiteExcludedPath(PathString path)
    {
        var value = path.Value ?? "";
        if (LiteExcludedPrefixes.Any(prefix =>
                value.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
                value.StartsWith(prefix + "/", StringComparison.OrdinalIgnoreCase)))
            return true;
        // AI incident analysis: /api/incidents/{id}/analysis[/regenerate]
        var segments = value.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length >= 4 && segments[0] == "api" && segments[1] == "incidents" && segments[3] == "analysis")
            return true;
        // Mail sending-IP confirmation lives under servers.
        if (value.EndsWith("/mail-sending-ip", StringComparison.OrdinalIgnoreCase))
            return true;
        return false;
    }

    public static IApplicationBuilder UseLiteEditionGate(this IApplicationBuilder app, KellaEdition edition)
    {
        if (edition != KellaEdition.Lite) return app;
        return app.Use(async (ctx, next) =>
        {
            if (IsLiteExcludedPath(ctx.Request.Path))
            {
                ctx.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }
            await next();
        });
    }

    public static void MapEditionEndpoints(this WebApplication app, KellaEdition edition)
    {
        app.MapGet("/api/edition", () => Results.Ok(new
        {
            edition = edition == KellaEdition.Lite ? "lite" : "full",
        })).AllowAnonymous();
    }
}
