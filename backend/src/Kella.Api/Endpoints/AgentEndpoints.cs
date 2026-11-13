using Microsoft.EntityFrameworkCore;
using Kella.Core;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Security;

namespace Kella.Api.Endpoints;

// ---- Contracts (SPEC §7, §8). Field names are an API contract with the Go agent. ----
public sealed record EnrollRequest(string EnrollmentKey, string Hostname, string Os, int CpuCount, int RamMb, string? PublicIp, string AgentVersion);
public sealed record EnrollResponse(Guid ServerId, string AgentToken, string CommandPublicKey);
public sealed record FactsRequest(List<string> Detected, List<string> Guards);
public sealed record AgentEventDto(string Id, DateTimeOffset Ts, string Module, string Type, string Severity, string? SourceIp, Dictionary<string, string>? Attrs);
public sealed record EventBatch(string AgentVersion, Guid ServerId, DateTimeOffset SentAt, List<AgentEventDto> Events);
public sealed record CommandDto(Guid Id, string Kind, Dictionary<string, string> Params, DateTimeOffset ExpiresAt, string Signature);
public sealed record CommandAck(bool Ok, string? Output);

public static class AgentEndpoints
{
    public const int MaxEventsPerBatch = 1000;

    public static void MapAgentEndpoints(this WebApplication app)
    {
        var g = app.MapGroup("/api/agent").WithTags("Agent");

        g.MapPost("/enroll", EnrollAsync).AllowAnonymous().RequireRateLimiting("enrollment");

        var authed = g.MapGroup("").AddEndpointFilter<AgentAuthFilter>();
        authed.MapPut("/facts", PutFactsAsync);
        authed.MapPost("/events", PostEventsAsync);
        authed.MapGet("/commands", GetCommandsAsync);
        authed.MapPost("/commands/{id:guid}/ack", AckCommandAsync);
    }

    private static async Task<IResult> EnrollAsync(EnrollRequest req, KellaDbContext db, OrgContext org, CommandSigner signer, CancellationToken ct)
    {
        var keyHash = Tokens.Hash(req.EnrollmentKey);
        var organizationId = await CredentialOrganization.EnrollmentAsync(db, keyHash, ct);
        if (organizationId is not Guid id || !await db.IsOrganizationActiveAsync(id, ct))
            return Results.Problem("Enrollment key is invalid or expired.", statusCode: 401);
        org.Set(id);
        var key = await db.EnrollmentKeys
            .FirstOrDefaultAsync(k => k.KeyHash == keyHash && k.ExpiresAt > DateTimeOffset.UtcNow && k.UsesLeft > 0, ct);
        if (key is null)
            return Results.Problem("Enrollment key is invalid or expired.", statusCode: 401);

        key.UsesLeft--;

        var token = Tokens.Create("kat_");
        var server = new Server
        {
            OrganizationId = key.OrganizationId,
            Name = req.Hostname,
            Hostname = req.Hostname,
            Os = req.Os,
            CpuCount = req.CpuCount,
            RamMb = req.RamMb,
            PublicIp = req.PublicIp,
            AgentVersion = req.AgentVersion,
            KeyHash = Tokens.Hash(token),
            Status = ServerStatus.Online,
            LastSeenAt = DateTimeOffset.UtcNow,
        };
        db.Servers.Add(server);
        db.AuditLog.Add(new AuditEntry
        {
            OrganizationId = key.OrganizationId, ActorType = "agent", ActorId = server.Id.ToString(),
            Verb = "server.enrolled", Target = $"server:{server.Id}",
            DataJson = System.Text.Json.JsonSerializer.Serialize(new { enrollmentKeyId = key.Id }),
        });
        await db.SaveChangesAsync(ct);
        return Results.Ok(new EnrollResponse(server.Id, token, signer.PublicKeyBase64));
    }

    private static async Task<IResult> PutFactsAsync(FactsRequest req, HttpContext http, KellaDbContext db, CancellationToken ct)
    {
        var server = AgentAuthFilter.CurrentServer(http);
        var tracked = await db.Servers.FirstAsync(s => s.Id == server.Id, ct);
        tracked.Detected = req.Detected;
        tracked.Guards = req.Guards;
        tracked.UpdatedAt = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    private static async Task<IResult> PostEventsAsync(EventBatch batch, HttpContext http, IEventBus bus, KellaDbContext db, CancellationToken ct)
    {
        var server = AgentAuthFilter.CurrentServer(http);
        if (batch.ServerId != server.Id) return Results.Problem("serverId does not match token.", statusCode: 403);
        if (batch.Events.Count > MaxEventsPerBatch) return Results.Problem($"Max {MaxEventsPerBatch} events per batch.", statusCode: 413);
        if (batch.Events.Any(e => string.IsNullOrWhiteSpace(e.Id) || string.IsNullOrWhiteSpace(e.Type) || string.IsNullOrWhiteSpace(e.Module)))
            return Results.Problem("Every event requires an id, type and module.", statusCode: 400);

        var assets = await db.Assets.AsNoTracking().Where(a => a.ServerId == server.Id).ToListAsync(ct);
        var accepted = 0;
        foreach (var e in batch.Events)
        {
            if (string.IsNullOrWhiteSpace(e.Type) || string.IsNullOrWhiteSpace(e.Module)) continue;
            var evt = new KellaEvent
            {
                Id = EventIdentity(server.Id, e.Id),
                OrganizationId = server.OrganizationId,
                ServerId = server.Id,
                Ts = e.Ts,
                Module = e.Module,
                Type = e.Type,
                Severity = Enum.TryParse<Severity>(e.Severity, true, out var sev) ? sev : Severity.Info,
                SourceIp = e.SourceIp,
                Attrs = e.Attrs ?? [],
            };
            EventAttribution.Apply(evt, assets);
            await bus.PublishAsync(evt, ct);
            accepted++;
        }

        var tracked = await db.Servers.FirstAsync(s => s.Id == server.Id, ct);
        tracked.LastSeenAt = DateTimeOffset.UtcNow;
        tracked.Status = ServerStatus.Online;
        tracked.AgentVersion = batch.AgentVersion;
        await db.SaveChangesAsync(ct);

        return Results.Ok(new { accepted });
    }

    // Wire IDs can be ULIDs or agent-generated hex. Preserve their identity across retried batches.
    private static Guid EventIdentity(Guid serverId, string id)
    {
        var hash = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes($"{serverId}:{id}"));
        return new Guid(hash.AsSpan(0, 16));
    }

    /// <summary>Long-poll: returns as soon as commands exist, or an empty list after <paramref name="wait"/> seconds.</summary>
    private static async Task<IResult> GetCommandsAsync(HttpContext http, KellaDbContext db, int? wait, CancellationToken ct)
    {
        var server = AgentAuthFilter.CurrentServer(http);
        var deadline = DateTimeOffset.UtcNow.AddSeconds(Math.Clamp(wait ?? 0, 0, 30));

        while (true)
        {
            if (!await db.IsOrganizationActiveAsync(server.OrganizationId, ct)) return Results.Unauthorized();
            var now = DateTimeOffset.UtcNow;
            var queued = await db.AgentCommands
                .Where(c => c.ServerId == server.Id && c.Status == "queued")
                .OrderBy(c => c.CreatedAt).Take(50).ToListAsync(ct);

            var ready = new List<(AgentCommand Command, AgentCommandPayload Payload)>();
            foreach (var command in queued)
            {
                var payload = AgentCommandPayloadJson.TryParse(command.Payload);
                if (payload is null || payload.ExpiresAt <= now)
                {
                    command.Status = "expired";
                    continue;
                }
                ready.Add((command, payload));
            }

            if (ready.Count > 0 || now >= deadline)
            {
                foreach (var (command, _) in ready) { command.Status = "sent"; command.FetchedAt = now; }
                await db.SaveChangesAsync(ct);
                return Results.Ok(ready.Select(x => new CommandDto(
                    x.Command.Id, x.Payload.Kind, x.Payload.Params, x.Payload.ExpiresAt, x.Command.Signature)));
            }
            await Task.Delay(1000, ct);
        }
    }

    private static async Task<IResult> AckCommandAsync(Guid id, CommandAck ack, HttpContext http, KellaDbContext db, CancellationToken ct)
    {
        var server = AgentAuthFilter.CurrentServer(http);
        var cmd = await db.AgentCommands.FirstOrDefaultAsync(c => c.Id == id && c.ServerId == server.Id, ct);
        if (cmd is null) return Results.NotFound();

        cmd.Status = ack.Ok ? "succeeded" : "failed";
        cmd.AckedAt = DateTimeOffset.UtcNow;

        var action = await db.Actions.FirstOrDefaultAsync(a => a.Id == cmd.ActionId, ct);
        if (action is not null)
        {
            if (ack.Ok)
            {
                await Infrastructure.Pipeline.ActionLifecycleHelper.MarkActionSucceededAsync(db, action, ct);
            }
            else
            {
                action.Status = ActionStatus.Failed;
                action.ExecutedAt = DateTimeOffset.UtcNow;
            }
            action.ResultJson = System.Text.Json.JsonSerializer.Serialize(ack);
            db.AuditLog.Add(new AuditEntry
            {
                OrganizationId = server.OrganizationId, ActorType = "agent", ActorId = server.Id.ToString(),
                Verb = $"action.{cmd.Status}", Target = $"action:{action.Id}", DataJson = action.ResultJson,
            });
        }
        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }
}

/// <summary>Authenticates "Authorization: Bearer kat_…" agent tokens and sets the organization for the request.</summary>
public sealed class AgentAuthFilter(KellaDbContext db, OrgContext org) : IEndpointFilter
{
    private const string ItemKey = "kella.server";

    public static Server CurrentServer(HttpContext http) => (Server)http.Items[ItemKey]!;

    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var header = ctx.HttpContext.Request.Headers.Authorization.ToString();
        if (!header.StartsWith("Bearer ", StringComparison.Ordinal)) return Results.Unauthorized();

        var hash = Tokens.Hash(header["Bearer ".Length..].Trim());
        var ct = ctx.HttpContext.RequestAborted;
        var organizationId = await CredentialOrganization.AgentAsync(db, hash, ct);
        if (organizationId is not Guid id || !await db.IsOrganizationActiveAsync(id, ct))
            return Results.Unauthorized();
        org.Set(id);
        var server = await db.Servers.AsNoTracking()
            .FirstOrDefaultAsync(s => s.KeyHash == hash && s.Status != ServerStatus.Disabled, ct);
        if (server is null) return Results.Unauthorized();
        ctx.HttpContext.Items[ItemKey] = server;
        return await next(ctx);
    }
}
