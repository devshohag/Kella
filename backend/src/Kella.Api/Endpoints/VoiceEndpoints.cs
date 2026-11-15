using System.Text.RegularExpressions;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Rules;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public sealed record VoicePrefixInput(string[] Allowed, string[] HighRisk);

public static partial class VoiceEndpoints
{
    public static void MapVoiceEndpoints(this WebApplication app)
    {
        var admin = app.MapGroup("/api/guards/voice").RequireAuthorization()
            .AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();
        admin.MapGet("/trunks/{id:guid}/prefixes", async (Guid id, KellaDbContext db, CancellationToken ct) =>
        {
            var trunk = await db.Assets.AsNoTracking().SingleOrDefaultAsync(a => a.Id == id && a.Kind == AssetKind.SipTrunk, ct);
            if (trunk is null) return Results.NotFound();
            var org = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == trunk.OrganizationId, ct);
            string[] Read(string key) => (org.Settings.GetValueOrDefault($"voice.trunk:{id:N}:{key}") ?? "")
                .Split(',', StringSplitOptions.RemoveEmptyEntries);
            return Results.Ok(new VoicePrefixInput(Read("allowed-prefixes"), Read("high-risk-prefixes")));
        });
        admin.MapPut("/trunks/{id:guid}/prefixes", async (Guid id, VoicePrefixInput input, KellaDbContext db,
            HttpContext http, CancellationToken ct) =>
        {
            if (input.Allowed is null || input.HighRisk is null || input.Allowed.Length > 64 || input.HighRisk.Length > 64 ||
                input.Allowed.Concat(input.HighRisk).Any(prefix => prefix is null || !DestinationPrefix().IsMatch(prefix)))
                return Results.Problem("Use up to 64 international prefixes per list, such as +880.", statusCode: 400);
            var trunk = await db.Assets.AsNoTracking().SingleOrDefaultAsync(a => a.Id == id && a.Kind == AssetKind.SipTrunk, ct);
            if (trunk is null) return Results.NotFound();
            var org = await db.Organizations.SingleAsync(o => o.Id == trunk.OrganizationId, ct);
            org.Settings[$"voice.trunk:{id:N}:allowed-prefixes"] = string.Join(",", input.Allowed.Distinct());
            org.Settings[$"voice.trunk:{id:N}:high-risk-prefixes"] = string.Join(",", input.HighRisk.Distinct());
            TenantEndpoints.Audit(db, org.Id, http, "voice.trunk_policy_updated", $"asset:{id}");
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            return Results.NoContent();
        });
        admin.MapPost("/incidents/{id:guid}/restrict", async (Guid id, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            var incident = await db.Incidents.AsNoTracking().SingleOrDefaultAsync(i => i.Id == id, ct);
            if (incident?.ServerId is not Guid server || !ActionPreconditions.TryIncidentAssetId(incident.Type, TollFraudRule.RuleCode, out var asset))
                return Results.NotFound();
            var trunk = await db.Assets.AsNoTracking().SingleOrDefaultAsync(a => a.Id == asset && a.Kind == AssetKind.SipTrunk, ct);
            if (trunk is null) return Results.NotFound();
            var action = Create(incident.OrganizationId, id, server, ActionKinds.RestrictVoiceTrunk, trunk.Identifier, http);
            action.Params["controlId"] = action.Id.ToString("D");
            return await SaveAsync(db, action, http, ct);
        });
        admin.MapPost("/actions/{id:guid}/request-restore", async (Guid id, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            var previous = await db.Actions.AsNoTracking().SingleOrDefaultAsync(a => a.Id == id &&
                a.Kind == ActionKinds.RestrictVoiceTrunk && a.Status == ActionStatus.Succeeded, ct);
            if (previous?.IncidentId is not Guid incident || !previous.Params.TryGetValue("trunk", out var trunk))
                return Results.NotFound();
            var restore = Create(previous.OrganizationId, incident, previous.ServerId, ActionKinds.RestoreVoiceTrunk, trunk, http);
            restore.Params["controlId"] = id.ToString("D");
            return await SaveAsync(db, restore, http, ct);
        });
    }

    private static KellaAction Create(Guid org, Guid incident, Guid server, string kind, string trunk, HttpContext http) => new()
    {
        OrganizationId = org, IncidentId = incident, ServerId = server, Kind = kind,
        Status = ActionStatus.PendingApproval, Mode = ActionMode.Approval, ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30),
        RequestedBy = http.User.FindFirst("sub")?.Value ?? "system", Params = new() { ["trunk"] = trunk },
        Label = $"{(kind == ActionKinds.RestrictVoiceTrunk ? "Restrict outbound traffic on" : "Restore outbound traffic on")} {trunk}"
    };

    private static async Task<IResult> SaveAsync(KellaDbContext db, KellaAction action, HttpContext http, CancellationToken ct)
    {
        await using var transaction = await IpActionGate.LockServerAsync(db, action.ServerId, ct);
        if (!await ActionPreconditions.CanTargetAsync(db, action, ct)) return Results.Conflict();
        var existing = await db.Actions.AsNoTracking().Where(a => a.ServerId == action.ServerId && a.Kind == action.Kind &&
            (a.Status == ActionStatus.PendingApproval || a.Status == ActionStatus.Queued || a.Status == ActionStatus.Sent ||
            a.Status == ActionStatus.Succeeded)).Select(a => a.Params).ToListAsync(ct);
        if (existing.Any(p => p.GetValueOrDefault("trunk") == action.Params["trunk"] &&
            (action.Kind == ActionKinds.RestrictVoiceTrunk || p.GetValueOrDefault("controlId") == action.Params["controlId"])))
            return Results.Conflict();
        db.Actions.Add(action);
        TenantEndpoints.Audit(db, action.OrganizationId, http, "action.requested", $"action:{action.Id}");
        await db.SaveChangesAsync(ct);
        if (transaction is not null) await transaction.CommitAsync(ct);
        return Results.Ok(new { action.Id });
    }

    [GeneratedRegex(@"\A\+[1-9][0-9]{0,3}\z")]
    internal static partial Regex DestinationPrefix();
}
