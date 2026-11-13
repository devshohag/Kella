using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public static class AgentCredentialEndpoints
{
    public static void MapAgentCredentialEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/servers/{id:guid}/credential").RequireAuthorization()
            .AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();
        group.MapPost("/rotate", (Guid id, KellaDbContext db, HttpContext http, CommandSigner signer, CancellationToken ct) =>
            ChangeAsync(id, db, http, signer.PublicKeyBase64, ct));
        group.MapPost("/revoke", (Guid id, KellaDbContext db, HttpContext http, CancellationToken ct) =>
            ChangeAsync(id, db, http, null, ct));
    }

    private static async Task<IResult> ChangeAsync(Guid id, KellaDbContext db, HttpContext http, string? publicKey, CancellationToken ct)
    {
        var server = await db.Servers.SingleOrDefaultAsync(s => s.Id == id, ct);
        if (server is null) return Results.NotFound();
        if (publicKey is not null && server.Status == ServerStatus.Disabled) return Results.Conflict();

        var token = publicKey is null ? null : Tokens.Create("kat_");
        server.KeyHash = token is null ? "" : Tokens.Hash(token);
        server.UpdatedAt = DateTimeOffset.UtcNow;
        TenantEndpoints.Audit(db, server.OrganizationId, http,
            token is null ? "agent.credential_revoked" : "agent.credential_rotated", $"server:{id}");
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            return Results.Conflict();
        }
        http.Response.Headers.CacheControl = "no-store";
        return token is null ? Results.NoContent() : Results.Ok(new EnrollResponse(id, token, publicKey!));
    }
}
