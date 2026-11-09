using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public sealed record TenantInput(string Name, string? ExternalRef, string? ContactEmail, string? ContactPhone, string? Plan);
public sealed record AssetInput(Guid ServerId, string Kind, string Identifier);

public static class TenantEndpoints
{
    public static void MapTenantEndpoints(this WebApplication app, bool requireAuth)
    {
        var g = app.MapGroup("/api/tenants").AddEndpointFilter<RequireOrgFilter>();
        if (requireAuth) g.RequireAuthorization();
        g.MapGet("", async (KellaDbContext db, Guid? cursor, int? limit, CancellationToken ct) =>
        {
            var query = db.Tenants.AsNoTracking();
            if (cursor.HasValue) query = query.Where(t => t.Id.CompareTo(cursor.Value) > 0);
            return await query.OrderBy(t => t.Id).Take(Math.Clamp(limit ?? 200, 1, 200)).ToListAsync(ct);
        });
        g.MapGet("/{id:guid}", async (Guid id, KellaDbContext db, CancellationToken ct) =>
        {
            var tenant = await db.Tenants.AsNoTracking().FirstOrDefaultAsync(t => t.Id == id, ct);
            if (tenant is null) return Results.NotFound();
            var assets = await db.Assets.AsNoTracking().Where(a => a.TenantId == id).OrderBy(a => a.Identifier).ToListAsync(ct);
            return Results.Ok(new { tenant, assets });
        });
        var writes = g.MapGroup("").AddEndpointFilter<AdminFilter>();
        writes.MapPost("", async (TenantInput input, KellaDbContext db, OrgContext org, HttpContext http, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(input.Name)) return Results.Problem("Tenant name is required.", statusCode: 400);
            var tenant = new Tenant { OrganizationId = org.OrganizationId!.Value, Name = input.Name.Trim(),
                ExternalRef = input.ExternalRef, ContactEmail = input.ContactEmail, ContactPhone = input.ContactPhone, Plan = input.Plan ?? "free" };
            db.Tenants.Add(tenant);
            Audit(db, tenant.OrganizationId, http, "tenant.created", $"tenant:{tenant.Id}");
            await db.SaveChangesAsync(ct);
            return Results.Created($"/api/tenants/{tenant.Id}", tenant);
        });
        writes.MapPut("/{id:guid}", async (Guid id, TenantInput input, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            var tenant = await db.Tenants.FirstOrDefaultAsync(t => t.Id == id, ct);
            if (tenant is null) return Results.NotFound();
            if (string.IsNullOrWhiteSpace(input.Name)) return Results.Problem("Tenant name is required.", statusCode: 400);
            tenant.Name = input.Name.Trim(); tenant.ExternalRef = input.ExternalRef; tenant.ContactEmail = input.ContactEmail;
            tenant.ContactPhone = input.ContactPhone; tenant.Plan = input.Plan ?? "free"; tenant.UpdatedAt = DateTimeOffset.UtcNow;
            Audit(db, tenant.OrganizationId, http, "tenant.updated", $"tenant:{tenant.Id}");
            await db.SaveChangesAsync(ct);
            return Results.Ok(tenant);
        });
        writes.MapPost("/{id:guid}/assets", async (Guid id, AssetInput input, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            var tenant = await db.Tenants.FirstOrDefaultAsync(t => t.Id == id, ct);
            if (tenant is null) return Results.NotFound();
            if (!await db.Servers.AnyAsync(s => s.Id == input.ServerId, ct)) return Results.Problem("Server does not belong to this organization.", statusCode: 400);
            var kindText = input.Kind.Replace("_", "");
            if (!Enum.TryParse<AssetKind>(kindText, true, out var kind) || !Enum.IsDefined(kind) || string.IsNullOrWhiteSpace(input.Identifier))
                return Results.Problem("A valid asset kind and identifier are required.", statusCode: 400);
            var identifier = EventAttribution.Normalize(input.Identifier);
            if (await db.Assets.AnyAsync(a => a.Kind == kind && a.Identifier.ToLower() == identifier, ct))
                return Results.Problem("This asset already belongs to a tenant.", statusCode: 409);
            var asset = new Asset { OrganizationId = tenant.OrganizationId, TenantId = id, ServerId = input.ServerId, Kind = kind, Identifier = identifier };
            db.Assets.Add(asset);
            Audit(db, tenant.OrganizationId, http, "asset.created", $"asset:{asset.Id}");
            await db.SaveChangesAsync(ct);
            return Results.Created($"/api/tenants/{id}", asset);
        });
    }

    internal static void Audit(KellaDbContext db, Guid org, HttpContext http, string verb, string target) =>
        db.AuditLog.Add(new AuditEntry { OrganizationId = org, ActorType = "user", ActorId = http.User.FindFirst("sub")?.Value ?? "dev", Verb = verb, Target = target });
}
