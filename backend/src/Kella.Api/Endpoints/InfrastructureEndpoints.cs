using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public static class InfrastructureEndpoints
{
    public static void MapInfrastructureEndpoints(this WebApplication app, bool requireAuth)
    {
        var group = app.MapGroup("/api/guards/infrastructure").AddEndpointFilter<RequireOrgFilter>();
        if (requireAuth) group.RequireAuthorization();
        group.MapGet("/{module}/{serverId:guid}", ReadAsync);

        var admin = group.MapGroup("").RequireAuthorization().AddEndpointFilter<AdminFilter>();
        admin.MapPost("/assets/{assetId:guid}/pause", RequestPauseAsync);
        admin.MapPost("/actions/{actionId:guid}/resume", RequestResumeAsync);
    }

    private static async Task<IResult> ReadAsync(string module, Guid serverId, KellaDbContext db, CancellationToken ct)
    {
        if (!InfrastructureEvents.Supports(module)) return Results.NotFound();
        var server = await db.Servers.AsNoTracking().SingleOrDefaultAsync(s => s.Id == serverId, ct);
        if (server is null || (module == "kubernetes") != (server.Os == "kubernetes")) return Results.NotFound();
        var now = DateTimeOffset.UtcNow;
        var inventoryType = module switch
        {
            "database" => EventTypes.DatabaseHealth,
            "container" => EventTypes.DockerInventory,
            _ => EventTypes.KubernetesInventory,
        };
        var inventoryCutoff = now.AddMinutes(module == "database" ? -15 : -5);
        var recentCutoff = now.AddDays(-1);
        var source = db.Events.AsNoTracking().Where(e => e.ServerId == serverId && e.Module == module && e.Ts <= now);
        var samples = await source.Where(e => e.Type == inventoryType && e.Ts >= inventoryCutoff)
            .OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id).Take(4000).ToListAsync(ct);
        var key = module == "database" ? "database" : module == "container" ? "container" : "workload";
        var inventory = samples.DistinctBy(item => item.Attrs.GetValueOrDefault(key)).Select(item => new
        {
            item.Id, item.AssetId, item.Ts, item.Attrs,
        });
        var activity = await source.Where(e => e.Type != inventoryType && e.Ts >= recentCutoff)
            .OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id).Take(100)
            .Select(e => new { e.Id, e.AssetId, e.Ts, e.Type, e.Attrs }).ToListAsync(ct);
        var actions = await db.Actions.AsNoTracking().Where(a => a.ServerId == serverId &&
                (module == "container" && (a.Kind == ActionKinds.PauseContainer || a.Kind == ActionKinds.ResumeContainer) ||
                 module == "kubernetes" && (a.Kind == ActionKinds.PauseRollout || a.Kind == ActionKinds.ResumeRollout)))
            .OrderByDescending(a => a.CreatedAt).Take(50).ToListAsync(ct);
        return Results.Ok(new { inventory, activity, actions, server.Capabilities });
    }

    private static async Task<IResult> RequestPauseAsync(Guid assetId, KellaDbContext db, HttpContext http, CancellationToken ct)
    {
        var asset = await db.Assets.AsNoTracking().SingleOrDefaultAsync(a => a.Id == assetId && a.Kind == AssetKind.Container, ct);
        if (asset?.ServerId is not Guid serverId) return Results.NotFound();
        var server = await db.Servers.AsNoTracking().SingleOrDefaultAsync(s => s.Id == serverId, ct);
        if (server is null) return Results.NotFound();
        var kube = server.Os == "kubernetes";
        var observed = await ActionPreconditions.LatestInfrastructureTargetAsync(db, serverId, assetId, kube, ct);
        if (observed is null || !observed.Attrs.TryGetValue("uid", out var uid)) return Results.Conflict();
        var segments = asset.Identifier.Split('/');
        if (kube && (segments.Length != 3 || segments[1] != "deployment")) return Results.Conflict();
        var kind = kube ? ActionKinds.PauseRollout : ActionKinds.PauseContainer;
        var target = kube ? $"{segments[0]}/{segments[2]}" : asset.Identifier;
        var action = Create(asset.OrganizationId, serverId, kind, $"Pause {(kube ? "rollout" : "container")} {target}", http);
        action.Params = new() { ["target"] = target, ["uid"] = uid, ["controlId"] = action.Id.ToString("D"), ["assetId"] = assetId.ToString("D") };
        return await SaveAsync(db, action, http, ct);
    }

    private static async Task<IResult> RequestResumeAsync(Guid actionId, KellaDbContext db, HttpContext http, CancellationToken ct)
    {
        var original = await db.Actions.AsNoTracking().SingleOrDefaultAsync(a => a.Id == actionId &&
            (a.Kind == ActionKinds.PauseContainer || a.Kind == ActionKinds.PauseRollout) &&
            (a.Status == ActionStatus.Succeeded || a.Status == ActionStatus.Failed), ct);
        if (original is null) return Results.NotFound();
        var kube = original.Kind == ActionKinds.PauseRollout;
        var action = Create(original.OrganizationId, original.ServerId, kube ? ActionKinds.ResumeRollout : ActionKinds.ResumeContainer,
            $"Resume {(kube ? "rollout" : "container")} {original.Params.GetValueOrDefault("target")}", http);
        action.Params = new(original.Params);
        return await SaveAsync(db, action, http, ct);
    }

    private static KellaAction Create(Guid org, Guid server, string kind, string label, HttpContext http) => new()
    {
        OrganizationId = org, ServerId = server, Kind = kind, Label = label,
        Mode = ActionMode.Approval, Status = ActionStatus.PendingApproval, ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30),
        RequestedBy = http.User.FindFirst("sub")?.Value ?? "system",
    };

    private static async Task<IResult> SaveAsync(KellaDbContext db, KellaAction action, HttpContext http, CancellationToken ct)
    {
        await using var transaction = await IpActionGate.LockServerAsync(db, action.ServerId, ct);
        if (!await ActionPreconditions.CanTargetAsync(db, action, ct) ||
            !ActionPause.IsRecovery(action.Kind) && await ActionPause.IsPausedAsync(db, action.OrganizationId, ct)) return Results.Conflict();
        var relevant = await db.Actions.AsNoTracking().Where(a => a.ServerId == action.ServerId && a.Kind == action.Kind &&
            (a.Status == ActionStatus.PendingApproval || a.Status == ActionStatus.Queued || a.Status == ActionStatus.Sent ||
             a.Status == ActionStatus.Succeeded)).Select(a => a.Params).ToListAsync(ct);
        if (relevant.Any(p => p.GetValueOrDefault("target") == action.Params["target"] &&
            p.GetValueOrDefault("uid") == action.Params["uid"] &&
            (!ActionPause.IsRecovery(action.Kind) || p.GetValueOrDefault("controlId") == action.Params["controlId"]))) return Results.Conflict();
        db.Actions.Add(action);
        TenantEndpoints.Audit(db, action.OrganizationId, http, "action.requested", $"action:{action.Id}");
        await db.SaveChangesAsync(ct);
        if (transaction is not null) await transaction.CommitAsync(ct);
        return Results.Ok(new { action.Id });
    }
}
