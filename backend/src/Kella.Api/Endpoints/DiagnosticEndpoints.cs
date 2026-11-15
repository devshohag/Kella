using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Kella.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public sealed record DiagnosticRequest(string Name);

public static class DiagnosticEndpoints
{
    public static void MapDiagnosticEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/servers/{id:guid}/diagnostics").RequireAuthorization()
            .AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();

        group.MapPost("", async (Guid id, DiagnosticRequest request, KellaDbContext db, HttpContext http,
            CommandSigner signer, CancellationToken ct) =>
        {
            var parameters = new Dictionary<string, string> { ["name"] = request.Name };
            if (!ActionPreconditions.Allows(ActionKinds.RunCheck, parameters)) return Results.BadRequest();
            var server = await db.Servers.AsNoTracking().SingleOrDefaultAsync(s => s.Id == id, ct);
            if (server is null) return Results.NotFound();
            if (server.Status != ServerStatus.Online || string.IsNullOrEmpty(server.KeyHash)) return Results.Conflict();
            if (request.Name != "proc" && request.Name.StartsWith("windows-", StringComparison.Ordinal) !=
                (server.Capabilities.GetValueOrDefault("platform.windows") == "available")) return Results.Conflict();
            await using var transaction = await IpActionGate.LockServerAsync(db, id, ct);
            var now = DateTimeOffset.UtcNow;
            var cutoff = now.AddSeconds(-10);
            if (await db.Actions.AnyAsync(a => a.ServerId == id && a.Kind == ActionKinds.RunCheck && a.CreatedAt > cutoff, ct))
                return Results.StatusCode(429);
            var actor = http.User.FindFirst("sub")!.Value;
            var action = new KellaAction
            {
                OrganizationId = server.OrganizationId, ServerId = id, Kind = ActionKinds.RunCheck,
                Mode = ActionMode.Approval, Status = ActionStatus.Queued, Params = parameters,
                RequestedBy = actor, ApprovedBy = actor, ExpiresAt = now.AddMinutes(2),
            };
            db.Actions.Add(action);
            db.AgentCommands.Add(AgentCommands.Queue(signer, id, action.Id, action.Kind, parameters, action.ExpiresAt.Value));
            TenantEndpoints.Audit(db, server.OrganizationId, http, "diagnostic.requested", $"action:{action.Id}");
            await db.SaveChangesAsync(ct);
            if (transaction is not null) await transaction.CommitAsync(ct);
            return Results.Accepted(value: new { action.Id });
        });

        group.MapGet("/{actionId:guid}", async (Guid id, Guid actionId, KellaDbContext db, CancellationToken ct) =>
        {
            var action = await db.Actions.AsNoTracking().SingleOrDefaultAsync(a => a.Id == actionId &&
                a.ServerId == id && a.Kind == ActionKinds.RunCheck, ct);
            if (action is null) return Results.NotFound();
            var status = action.Status == ActionStatus.Queued && action.ExpiresAt <= DateTimeOffset.UtcNow
                ? ActionStatus.Expired : action.Status;
            var result = action.ResultJson is null ? null : System.Text.Json.JsonSerializer.Deserialize<CommandAck>(action.ResultJson);
            return Results.Ok(new { status, output = result?.Output });
        });
    }
}
