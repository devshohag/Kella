using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

/// <summary>Fail closed for authenticated users; the explicit local dev bypass remains usable.</summary>
public sealed class ResponderFilter(KellaDbContext db) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var user = context.HttpContext.User;
        if (user.Identity?.IsAuthenticated == true &&
            user.FindFirst("role")?.Value is not ("Owner" or "Admin" or "Responder"))
        {
            // Keep other organizations' action IDs indistinguishable from nonexistent IDs.
            if (context.HttpContext.Request.Path.StartsWithSegments("/api/actions") &&
                Guid.TryParse(context.HttpContext.Request.RouteValues["id"]?.ToString(), out var actionId) &&
                !await db.Actions.AnyAsync(a => a.Id == actionId, context.HttpContext.RequestAborted))
                return Results.NotFound();
            return Results.Problem("Responder access is required.", statusCode: 403);
        }
        return await next(context);
    }
}

public sealed class AdminFilter : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var user = context.HttpContext.User;
        if (user.Identity?.IsAuthenticated == true && user.FindFirst("role")?.Value is not ("Owner" or "Admin"))
            return Results.Problem("Admin access is required.", statusCode: 403);
        return await next(context);
    }
}

/// <summary>
/// Direct-signup accounts must verify their email before creating anything
/// that makes outbound requests or public pages (monitors, alert channels,
/// status page) — otherwise a throwaway address gets a free request cannon.
/// AppSumo buyers and grandfathered users have no pending token and pass.
/// </summary>
public sealed class VerifiedEmailFilter(KellaDbContext db) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        if (Guid.TryParse(context.HttpContext.User.FindFirst("sub")?.Value, out var userId))
        {
            var pending = await db.Users.AsNoTracking()
                .Where(u => u.Id == userId)
                .Select(u => u.EmailVerifyTokenHash != null && u.EmailVerifiedAt == null)
                .FirstOrDefaultAsync(context.HttpContext.RequestAborted);
            if (pending)
                return Results.Problem(
                    "Verify your email first. Use the link we sent, or request a new one from the banner above.",
                    statusCode: 403,
                    extensions: new Dictionary<string, object?> { ["error"] = "email_unverified" });
        }
        return await next(context);
    }
}
