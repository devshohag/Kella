using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Kella.Api.Endpoints;

public sealed record WorkspaceInput(string Name);
public sealed record ViewerScopeInput(Guid? WorkspaceId, Guid? TenantId);
public sealed record MemberInput(string Email, string Name, string Role, string Password);

public static class OwnershipEndpoints
{
    public static void MapOwnershipEndpoints(this WebApplication app, bool requireAuth)
    {
        var group = app.MapGroup("/api").AddEndpointFilter<RequireOrgFilter>();
        if (requireAuth) group.RequireAuthorization();

        group.MapGet("/workspaces", async (KellaDbContext db, Guid? cursor, int? limit, CancellationToken ct) =>
        {
            var query = db.Workspaces.AsNoTracking();
            if (cursor.HasValue) query = query.Where(w => w.Id.CompareTo(cursor.Value) > 0);
            return await query.OrderBy(w => w.Id).Take(Math.Clamp(limit ?? 200, 1, 200)).ToListAsync(ct);
        });
        group.MapGet("/assets", async (KellaDbContext db, HttpContext http, Guid? cursor, int? limit, CancellationToken ct) =>
        {
            var access = DashboardScope.From(http);
            var query = db.Assets.AsNoTracking();
            if (access.WorkspaceId is Guid workspace) query = query.Where(a => a.WorkspaceId == workspace);
            if (access.TenantId is Guid tenant) query = query.Where(a => a.TenantId == tenant);
            if (cursor.HasValue) query = query.Where(a => a.Id.CompareTo(cursor.Value) > 0);
            return await query.OrderBy(a => a.Id).Take(Math.Clamp(limit ?? 200, 1, 200)).ToListAsync(ct);
        }).WithMetadata(new ScopedDashboardRead());

        var writes = group.MapGroup("").AddEndpointFilter<AdminFilter>();
        writes.MapPut("/users/{id:guid}/viewer-scope", async (Guid id, ViewerScopeInput input, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            var user = await db.Users.SingleOrDefaultAsync(u => u.Id == id && u.Role == UserRole.Viewer, ct);
            if (user is null) return Results.NotFound();
            if (input.WorkspaceId is Guid workspace && !await db.Workspaces.AnyAsync(w => w.Id == workspace, ct) ||
                input.TenantId is Guid tenant && !await db.Tenants.AnyAsync(t => t.Id == tenant, ct))
                return Results.NotFound();
            user.WorkspaceAccessId = input.WorkspaceId;
            user.TenantAccessId = input.TenantId;
            user.UpdatedAt = DateTimeOffset.UtcNow;
            TenantEndpoints.Audit(db, user.OrganizationId, http, "user.viewer_scope_updated", $"user:{user.Id}");
            await db.SaveChangesAsync(ct);
            return Results.NoContent();
        }).RequireAuthorization();
        writes.MapPost("/workspaces", async (WorkspaceInput input, KellaDbContext db, OrgContext org, HttpContext http, CancellationToken ct) =>
        {
            var name = input.Name?.Trim();
            if (string.IsNullOrEmpty(name) || name.Length > 200)
                return Results.Problem("Workspace name must be 1–200 characters.", statusCode: 400);
            if (await db.Workspaces.AnyAsync(w => w.Name == name, ct))
                return Results.Problem("Workspace name already exists.", statusCode: 409);
            var workspace = new Workspace { OrganizationId = org.OrganizationId!.Value, Name = name };
            db.Workspaces.Add(workspace);
            TenantEndpoints.Audit(db, workspace.OrganizationId, http, "workspace.created", $"workspace:{workspace.Id}");
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
            {
                return Results.Problem("Workspace name already exists.", statusCode: 409);
            }
            return Results.Created("/api/workspaces", workspace);
        });
        // Team member creation (Lite tiers cap members; Full is unlimited).
        writes.MapPost("/users", async (MemberInput input, KellaDbContext db, OrgContext org,
            HttpContext http, PlanLimitService plans, IPasswordHasher<User> hasher, CancellationToken ct) =>
        {
            var email = input.Email?.Trim().ToLowerInvariant();
            var name = input.Name?.Trim();
            if (string.IsNullOrEmpty(email) || !email.Contains('@') || email.Length > 320 ||
                string.IsNullOrEmpty(name) || name.Length > 200 ||
                !Enum.TryParse<UserRole>(input.Role, true, out var role) || !Enum.IsDefined(role) ||
                role == UserRole.Owner || (input.Password?.Length ?? 0) < 12)
                return Results.Problem(
                    "A valid email, name, role (Admin, Responder or Viewer) and a password of at least 12 characters are required.",
                    statusCode: 400);
            var check = await plans.CheckMemberAsync(org.OrganizationId!.Value, ct);
            if (!check.Allowed) return PlanEndpoints.PlanLimitError(check);
            if (await db.Users.AnyAsync(u => u.Email == email, ct))
                return Results.Problem("A user with this email already exists.", statusCode: 409);
            var user = new User
            {
                OrganizationId = org.OrganizationId!.Value, Email = email, Name = name, Role = role,
            };
            user.PasswordHash = hasher.HashPassword(user, input.Password!);
            db.Users.Add(user);
            TenantEndpoints.Audit(db, user.OrganizationId, http, "user.created", $"user:{user.Id}");
            await db.SaveChangesAsync(ct);
            return Results.Created($"/api/users/{user.Id}",
                new { user.Id, user.Email, user.Name, Role = user.Role.ToString() });
        });
        writes.MapPost("/assets", (AssetInput input, KellaDbContext db, OrgContext org, HttpContext http, CancellationToken ct) =>
            SaveAssetAsync(db, org, http, input, null, ct));
        writes.MapPut("/assets/{id:guid}", (Guid id, AssetInput input, KellaDbContext db, OrgContext org, HttpContext http, CancellationToken ct) =>
            SaveAssetAsync(db, org, http, input, id, ct));
    }

    internal static async Task<IResult> SaveAssetAsync(KellaDbContext db, OrgContext org, HttpContext http, AssetInput input, Guid? id, CancellationToken ct)
    {
        var asset = id.HasValue ? await db.Assets.FirstOrDefaultAsync(a => a.Id == id, ct) : null;
        if (id.HasValue && asset is null) return Results.NotFound();
        if (input.TenantId is Guid tenantId && !await db.Tenants.AnyAsync(t => t.Id == tenantId, ct))
            return Results.NotFound();
        if (input.WorkspaceId is Guid workspaceId && !await db.Workspaces.AnyAsync(w => w.Id == workspaceId, ct))
            return Results.Problem("Workspace does not belong to this organization.", statusCode: 400);
        if (!await db.Servers.AnyAsync(s => s.Id == input.ServerId, ct))
            return Results.Problem("Server does not belong to this organization.", statusCode: 400);
        var identifier = EventAttribution.Normalize(input.Identifier ?? "");
        if (!Enum.TryParse<AssetKind>(input.Kind?.Replace("_", ""), true, out var kind) ||
            !Enum.IsDefined(kind) || identifier.Length is 0 or > 1024)
            return Results.Problem("A valid asset kind and identifier are required.", statusCode: 400);
        if (await db.Assets.AnyAsync(a => a.Id != id && a.Kind == kind && a.Identifier.ToLower() == identifier, ct))
            return Results.Problem("This asset is already mapped.", statusCode: 409);

        if (asset is null)
        {
            asset = new Asset { OrganizationId = org.OrganizationId!.Value, Identifier = identifier };
            db.Assets.Add(asset);
        }
        asset.TenantId = input.TenantId;
        asset.WorkspaceId = input.WorkspaceId;
        asset.ServerId = input.ServerId;
        asset.Kind = kind;
        asset.Identifier = identifier;
        asset.UpdatedAt = DateTimeOffset.UtcNow;
        TenantEndpoints.Audit(db, asset.OrganizationId, http, id.HasValue ? "asset.updated" : "asset.created", $"asset:{asset.Id}");
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return Results.Problem("This asset is already mapped.", statusCode: 409);
        }
        return id.HasValue ? Results.Ok(asset) : Results.Created(
            input.TenantId is Guid owner ? $"/api/tenants/{owner}" : "/api/assets", asset);
    }
}
