using Microsoft.EntityFrameworkCore;
using Kella.Core;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Kella.Infrastructure.Security;

namespace Kella.Api.Endpoints;

// ---- Contracts (SPEC §7, §8). Field names are an API contract with the Go agent. ----
public sealed record EnrollRequest(string EnrollmentKey, string Hostname, string Os, int CpuCount, int RamMb, string? PublicIp, string AgentVersion);
public sealed record EnrollResponse(Guid ServerId, string AgentToken, string CommandPublicKey);
public sealed record FactsRequest(List<string> Detected, List<string> Guards, Dictionary<string, string>? Capabilities = null);
public sealed record AgentEventDto(string Id, DateTimeOffset Ts, string Module, string Type, string Severity, string? SourceIp, Dictionary<string, string>? Attrs);
public sealed record EventBatch(string AgentVersion, Guid ServerId, DateTimeOffset SentAt, List<AgentEventDto> Events,
    int SchemaVersion = 1, string? Platform = null);
public sealed record CommandDto(Guid Id, string Kind, Dictionary<string, string> Params, DateTimeOffset ExpiresAt, string Signature,
    int Version, Guid ServerId, Guid ActionId);
public sealed record CommandAck(bool Ok, string? Output);

public static class AgentEndpoints
{
    public const int MaxEventsPerBatch = 1000;
    private static readonly HashSet<string> SupportedEventTypes = typeof(EventTypes).GetFields()
        .Select(field => (string)field.GetRawConstantValue()!).ToHashSet(StringComparer.Ordinal);

    public static void MapAgentEndpoints(this WebApplication app)
    {
        var g = app.MapGroup("/api/agent").WithTags("Agent");

        g.MapPost("/enroll", EnrollAsync).AllowAnonymous().RequireRateLimiting("enrollment");

        var authed = g.MapGroup("").AddEndpointFilter<AgentAuthFilter>();
        authed.MapPut("/facts", PutFactsAsync);
        authed.MapPost("/events", PostEventsAsync)
            .WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(4 * 1024 * 1024));
        authed.MapGet("/commands", GetCommandsAsync);
        authed.MapGet("/firewall-policy", async (HttpContext http, KellaDbContext db, CancellationToken ct) =>
        {
            var server = AgentAuthFilter.CurrentServer(http);
            var organization = await db.Organizations.AsNoTracking()
                .SingleOrDefaultAsync(o => o.Id == server.OrganizationId && o.DisabledAt == null, ct);
            return organization is null ? Results.Unauthorized() : Results.Ok(new
            {
                entries = OrganizationIpAllowlist.Read(organization.Settings),
                paused = ActionPause.IsPaused(organization),
            });
        });
        authed.MapPost("/commands/{id:guid}/ack", AckCommandAsync);
    }

    private static async Task<IResult> EnrollAsync(EnrollRequest req, KellaDbContext db, OrgContext org, CommandSigner signer, PlanLimitService plans, EditionState edition, CancellationToken ct)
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

        // Lite is the Linux server guard: Windows agents belong to Full Kella.
        if (edition.IsLite && (req.Os.Contains("windows", StringComparison.OrdinalIgnoreCase) ||
                req.Os.Contains("kubernetes", StringComparison.OrdinalIgnoreCase)))
            return Results.Problem("This edition supports Linux agents only. Windows and Kubernetes need Full Kella.", statusCode: 403);

        // Plan limit blocks the new server without consuming the enrollment key.
        var check = await plans.CheckServerAsync(id, ct);
        if (!check.Allowed) return PlanEndpoints.PlanLimitError(check);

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
            Status = ServerStatus.Pending,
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
        if (req.Capabilities is { } capabilities && (capabilities.Count > 64 || capabilities.Any(entry =>
            entry.Key.Length is < 1 or > 64 || entry.Key.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-')) ||
            (entry.Key.StartsWith("version.", StringComparison.Ordinal)
                ? entry.Key.Length == "version.".Length || entry.Value is not { Length: > 0 and <= 64 } ||
                  !char.IsAsciiDigit(entry.Value[0]) || entry.Value.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '+' or '~' or '-'))
                : entry.Key is "ip.postfix.smtp_bind_v4" or "ip.postfix.smtp_bind_v6"
                    ? !ValidSmtpBindIp(entry.Key, entry.Value)
                    : entry.Value is not ("available" or "enabled" or "needs-configuration" or "unsupported" or "permission-denied" or "degraded")))))
            return Results.Problem("Invalid capabilities report.", statusCode: 400);
        var server = AgentAuthFilter.CurrentServer(http);
        var tracked = await db.Servers.FirstAsync(s => s.Id == server.Id, ct);
        tracked.Detected = req.Detected;
        tracked.Guards = req.Guards;
        if (req.Capabilities is not null) tracked.Capabilities = req.Capabilities;
        tracked.UpdatedAt = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    private static bool ValidSmtpBindIp(string key, string? value) =>
        value is { Length: > 0 and <= 45 } && !value.Contains('%') &&
        System.Net.IPAddress.TryParse(value, out var address) && !address.IsIPv4MappedToIPv6 &&
        !address.Equals(System.Net.IPAddress.Any) && !address.Equals(System.Net.IPAddress.IPv6Any) &&
        address.AddressFamily == (key.EndsWith("v4", StringComparison.Ordinal)
            ? System.Net.Sockets.AddressFamily.InterNetwork : System.Net.Sockets.AddressFamily.InterNetworkV6);

    private static async Task<IResult> PostEventsAsync(EventBatch batch, HttpContext http, KellaDbContext db,
        Kella.Infrastructure.Licensing.AppSumoLicenseService licenses, CancellationToken ct)
    {
        var server = AgentAuthFilter.CurrentServer(http);
        // Lite refund grace (L6): after 7 days deactivated, new events stop.
        if (!await licenses.AcceptsAgentEventsAsync(server.OrganizationId, DateTimeOffset.UtcNow, ct))
            return Results.Problem("This license was deactivated and the grace period has ended.", statusCode: 403);
        if (batch.ServerId != server.Id) return Results.Problem("serverId does not match token.", statusCode: 403);
        var now = DateTimeOffset.UtcNow;
        if (batch.Events is null || batch.SchemaVersion != 1 || batch.Platform?.Length > 32 ||
            string.IsNullOrWhiteSpace(batch.AgentVersion) || batch.AgentVersion.Length > 64 ||
            batch.SentAt == default || batch.SentAt > now.AddMinutes(5))
            return Results.Problem("Invalid event batch metadata.", statusCode: 400);
        if (batch.Events.Count > MaxEventsPerBatch) return Results.Problem($"Max {MaxEventsPerBatch} events per batch.", statusCode: 413);
        var clusterOperator = server.Os == "kubernetes";
        if ((batch.Platform == "kubernetes") != clusterOperator)
            return Results.Problem("The batch platform does not match enrollment.", statusCode: 400);
        if (batch.Events.Any(e => e is null || string.IsNullOrWhiteSpace(e.Id) || e.Id.Length > 128 ||
            e.Ts < now.AddDays(-90) || e.Ts > now.AddMinutes(5) ||
            e.Type is null || !SupportedEventTypes.Contains(e.Type) || e.Type == EventTypes.MailCampaignConfirmed ||
            string.IsNullOrEmpty(e.Module) || !e.Type.StartsWith(e.Module + ".", StringComparison.Ordinal) ||
            !Enum.TryParse<Severity>(e.Severity, true, out var severity) || !Enum.IsDefined(severity) ||
            (e.SourceIp is not null && !System.Net.IPAddress.TryParse(e.SourceIp, out _)) ||
            (e.Type == EventTypes.FileChanged && !ValidFileChange(e.Attrs, batch.Platform)) ||
            (e.Type.StartsWith("server.windows_", StringComparison.Ordinal) &&
                (batch.Platform != "windows" || !ValidWindowsEvent(e))) ||
            (e.Module == Modules.Voice && !ValidVoiceEvent(e)) ||
            (MailFilterEvents.Supports(e.Type) && (e.SourceIp is not null || !MailFilterEvents.Valid(e.Type, e.Attrs))) ||
            (InfrastructureEvents.Supports(e.Module) && !InfrastructureEvents.Valid(e.Type, e.SourceIp, e.Attrs)) ||
            (clusterOperator ? e.Module != "kubernetes" && e.Type != EventTypes.ServerHeartbeat ||
                e.Module == "kubernetes" && e.Attrs?.GetValueOrDefault("cluster") != server.Hostname : e.Module == "kubernetes") ||
            (e.Module == "web" && e.SourceIp is not null) ||
            (e.Attrs is not null && (e.Attrs.Count > 64 || e.Attrs.Any(a => a.Key.Length > 128 || a.Value is null || a.Value.Length > 4096)))))
            return Results.Problem("The batch contains an invalid event.", statusCode: 400);

        var assets = await db.Assets.AsNoTracking().Where(a => a.ServerId == server.Id).ToListAsync(ct);
        var ids = batch.Events.Select(e => EventIdentity(server.Id, e.Id)).Distinct().ToArray();
        var stored = (await db.EventReceipts.Where(r => ids.Contains(r.Id)).Select(r => r.Id).ToListAsync(ct)).ToHashSet();
        stored.UnionWith(await db.Events.Where(e => e.ServerId == server.Id && ids.Contains(e.Id)).Select(e => e.Id).ToListAsync(ct));
        var accepted = 0;
        DateTimeOffset? heartbeatAt = null;
        foreach (var e in batch.Events)
        {
            if (!stored.Add(EventIdentity(server.Id, e.Id))) continue;
            var evt = new KellaEvent
            {
                Id = EventIdentity(server.Id, e.Id),
                OrganizationId = server.OrganizationId,
                ServerId = server.Id,
                Ts = e.Ts.ToUniversalTime(),
                Module = e.Module,
                Type = e.Type,
                Severity = Enum.TryParse<Severity>(e.Severity, true, out var sev) ? sev : Severity.Info,
                SourceIp = e.SourceIp,
                Attrs = e.Attrs ?? [],
            };
            EventAttribution.Apply(evt, assets);
            if (evt.Type == EventTypes.ServerHeartbeat && evt.Ts <= now &&
                (heartbeatAt is null || evt.Ts > heartbeatAt))
                heartbeatAt = evt.Ts;
            db.Events.Add(evt);
            db.EventReceipts.Add(new EventReceipt
            {
                Id = evt.Id, OrganizationId = evt.OrganizationId, EventTs = evt.Ts, ReceivedAt = now,
                SchemaVersion = batch.SchemaVersion, Platform = batch.Platform,
            });
            accepted++;
        }

        var tracked = await db.Servers.FirstAsync(s => s.Id == server.Id, ct);
        if (tracked.LastSeenAt is null || tracked.LastSeenAt < now)
            tracked.LastSeenAt = now;
        if (heartbeatAt is { } sample && (tracked.LastHeartbeatAt is null || sample > tracked.LastHeartbeatAt))
            tracked.LastHeartbeatAt = sample;
        tracked.AgentVersion = batch.AgentVersion;
        // Phase E snapshots keep per-server service/container status current.
        foreach (var e in batch.Events)
        {
            if (e.Type == EventTypes.ServicesSnapshot && e.Attrs is not null)
            {
                tracked.FailedServices = (e.Attrs.GetValueOrDefault("failed") ?? "")
                    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Where(u => u.Length <= 128).Take(50).ToList();
                tracked.ServicesCheckedAt = now;
            }
            else if (e.Type == EventTypes.SoftwareSnapshot && e.Attrs is not null &&
                     e.Attrs.TryGetValue("packages", out var packages) && packages.Length <= 4000 &&
                     Kella.Core.CveWatch.ParseSoftwareSnapshot(packages).Count > 0)
            {
                tracked.SoftwareJson = packages;
                tracked.SoftwareCheckedAt = now;
            }
            else if (e.Type == EventTypes.ContainersSnapshot && e.Attrs is not null &&
                     e.Attrs.TryGetValue("containers", out var containers) && containers.Length <= 4000)
            {
                try
                {
                    using var doc = System.Text.Json.JsonDocument.Parse(containers);
                    if (doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Array)
                    {
                        tracked.ContainersJson = containers;
                        tracked.ContainersCheckedAt = now;
                    }
                }
                catch (System.Text.Json.JsonException) { /* ignore malformed snapshot */ }
            }
        }
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateConcurrencyException)
        {
            return Results.Problem("Concurrent server update. Retry the batch.", statusCode: 503);
        }
        catch (DbUpdateException ex) when (ex.InnerException is Npgsql.PostgresException { SqlState: Npgsql.PostgresErrorCodes.UniqueViolation })
        {
            return Results.Problem("Concurrent event upload. Retry the batch.", statusCode: 503);
        }

        return Results.Ok(new { accepted });
    }

    private static bool ValidFileChange(Dictionary<string, string>? attrs, string? platform) =>
        attrs is { Count: 4 } &&
        attrs.GetValueOrDefault("path") is { Length: > 1 and <= 4096 } path &&
        (platform == "windows" ? path.Length > 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '\\' &&
            !path.AsSpan(3).Contains(':') && !path.Any(char.IsControl) : path[0] == '/') &&
        attrs.GetValueOrDefault("change") is "created" or "modified" or "deleted" or "permissions" &&
        attrs.GetValueOrDefault("previousMode") is { Length: > 0 and <= 32 } &&
        attrs.GetValueOrDefault("mode") is { Length: > 0 and <= 32 };

    private static bool ValidWindowsEvent(AgentEventDto value)
    {
        if (value.Attrs is not { } attrs || attrs.Values.Any(v => v is null)) return false;
        var id = attrs.GetValueOrDefault("eventId");
        if (attrs.TryGetValue("name", out var name) && (name.Length is < 1 or > 128 || name.Any(c =>
            !char.IsAsciiLetterOrDigit(c) && c is not ('_' or '.' or '$' or ' ' or '@' or '-')))) return false;
        if (value.Type is EventTypes.WindowsRdpFailed or EventTypes.WindowsRdpSucceeded)
            return id == (value.Type == EventTypes.WindowsRdpFailed ? "4625" : "4624") &&
                attrs.Keys.All(k => k is "eventId" or "name");
        if (value.SourceIp is not null) return false;
        if (value.Type == EventTypes.WindowsActivity)
            return attrs.Keys.All(k => k is "eventId" or "signal" or "name") &&
                (id, attrs.GetValueOrDefault("signal")) is ("4720", "account-created") or ("4732", "local-admin-member-added") or
                    ("7045", "service-installed" or "service-user-writable-path") or ("4688", "elevated-user-writable-process");
        if (attrs.TryGetValue("threatId", out var threat) && (threat.Length is < 1 or > 20 || !threat.All(char.IsAsciiDigit))) return false;
        return value.Type == EventTypes.WindowsMalware && attrs.Keys.All(k => k is "eventId" or "status" or "threatId") &&
            (id, attrs.GetValueOrDefault("status")) is ("1116", "detected") or ("1117", "quarantined" or "action-completed") or
                ("1118" or "1119", "action-failed") or ("1009", "restored") or ("1010", "restore-failed");
    }

    private static bool ValidVoiceEvent(AgentEventDto value)
    {
        if (value.Attrs is not { } attrs || attrs.Values.Any(v => v is null)) return false;
        bool Identifier(string key) => attrs.GetValueOrDefault(key) is { Length: > 0 and <= 64 } id &&
            char.IsAsciiLetterOrDigit(id[0]) && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-');
        if (attrs.ContainsKey("trunk") && !Identifier("trunk")) return false;
        if (value.Type is EventTypes.VoiceSipAuthFailed or EventTypes.VoiceSipAuthSucceeded)
            return value.SourceIp is not null && (!attrs.ContainsKey("user") || Identifier("user")) &&
                attrs.All(a => a.Key is "trunk" or "user" || a.Key == "service" && a.Value is "asterisk-pjsip" or "freeswitch-sofia" ||
                    a.Key == "userAgent" && a.Value.Length <= 128 && !a.Value.Any(char.IsControl));
        if (value.SourceIp is not null || !Identifier("trunk") ||
            (attrs.TryGetValue("callId", out var callId) && (callId.Length != 64 || !callId.All(char.IsAsciiHexDigit))) ||
            attrs.GetValueOrDefault("direction") is not ("inbound" or "outbound")) return false;
        return value.Type switch
        {
            EventTypes.VoiceCallStarted => attrs.All(a => a.Key is "trunk" or "callId" or "direction" ||
                a.Key == "destination" && VoiceEndpoints.DestinationPrefix().IsMatch(a.Value)),
            EventTypes.VoiceCallEnded => attrs.ContainsKey("callId") &&
                attrs.All(a => a.Key is "trunk" or "callId" or "direction" ||
                    a.Key == "outcome" && a.Value is "answered" or "busy" or "failed" or "no-answer" or "unknown"),
            _ => false
        };
    }

    // Wire IDs can be ULIDs or agent-generated hex. Preserve their identity across retried batches.
    private static Guid EventIdentity(Guid serverId, string id)
    {
        var hash = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes($"{serverId}:{id}"));
        return new Guid(hash.AsSpan(0, 16));
    }

    /// <summary>Long-poll: returns as soon as commands exist, or an empty list after <paramref name="wait"/> seconds.</summary>
    private static async Task<IResult> GetCommandsAsync(HttpContext http, KellaDbContext db, CommandSigner signer, IConfiguration config, int? wait, CancellationToken ct)
    {
        var server = AgentAuthFilter.CurrentServer(http);
        var deadline = DateTimeOffset.UtcNow.AddSeconds(Math.Clamp(wait ?? 0, 0, 30));

        while (true)
        {
            await using var deliveryTransaction = await IpActionGate.LockDeliveryAsync(db, server.OrganizationId, ct);
            var policy = await db.Organizations.AsNoTracking().SingleOrDefaultAsync(o => o.Id == server.OrganizationId && o.DisabledAt == null, ct);
            if (policy is null) return Results.Unauthorized();
            var allowlist = OrganizationIpAllowlist.Read(policy.Settings);
            var target = await db.Servers.Where(s => s.Id == server.Id && s.KeyHash == server.KeyHash &&
                s.Status != ServerStatus.Disabled).Select(s => new { s.PublicIp }).SingleOrDefaultAsync(ct);
            if (target is null) return Results.Unauthorized();
            var now = DateTimeOffset.UtcNow;
            var retryBefore = now.AddMinutes(-2);
            var eligible = db.AgentCommands
                .Where(c => c.ServerId == server.Id && (c.Status == "queued" ||
                    (c.Status == "sent" && c.FetchedAt <= retryBefore)));
            if (ActionPause.IsPaused(policy))
                eligible = eligible.Where(c => db.Actions.Any(a => a.Id == c.ActionId &&
                    (a.Kind == ActionKinds.ReleaseSender || a.Kind == ActionKinds.UnblockIp ||
                        a.Kind == ActionKinds.RestoreSiteCpu || a.Kind == ActionKinds.RestoreVoiceTrunk || a.Kind == ActionKinds.RunCheck ||
                        a.Kind == ActionKinds.ResumeContainer || a.Kind == ActionKinds.ResumeRollout)));
            var recoveryIds = db.Actions.Where(a => a.ServerId == server.Id &&
                (a.Kind == ActionKinds.ReleaseSender || a.Kind == ActionKinds.UnblockIp ||
                    a.Kind == ActionKinds.RestoreSiteCpu || a.Kind == ActionKinds.RestoreVoiceTrunk ||
                    a.Kind == ActionKinds.ResumeContainer || a.Kind == ActionKinds.ResumeRollout)).Select(a => a.Id);
            var queued = await eligible.OrderByDescending(c => recoveryIds.Contains(c.ActionId))
                .ThenBy(c => c.CreatedAt).ThenBy(c => c.Id).Take(50).ToListAsync(ct);

            var cutoff = now.AddMinutes(-1);
            var deliveries = db.AgentCommands.Where(c => c.EnforcementDeliveredAt > cutoff &&
                db.Servers.Any(s => s.Id == c.ServerId));
            var organizationBudget = Math.Clamp(config.GetValue("Kella:Actions:OrganizationPerMinute", 100), 1, 100);
            var serverBudget = Math.Clamp(config.GetValue("Kella:Actions:ServerPerMinute", 20), 1, 20);
            if (queued.Count > 0)
            {
                organizationBudget -= await deliveries.CountAsync(ct);
                serverBudget -= await deliveries.CountAsync(c => c.ServerId == server.Id, ct);
            }

            var ready = new List<(AgentCommand Command, AgentCommandPayload Payload)>();
            foreach (var command in queued)
            {
                var payload = AgentCommandPayloadJson.TryParse(command.Payload);
                if (payload is null || payload.Params is null || string.IsNullOrWhiteSpace(payload.Kind) || payload.ExpiresAt <= now ||
                    payload.Version is not (1 or CommandSigner.ProtocolVersion))
                {
                    command.Status = "expired";
                    continue;
                }
                if (http.Request.Headers["X-Kella-Command-Version"] != "2")
                    return Results.Problem("Upgrade the agent to command protocol v2.", statusCode: 426);
                if (!ActionPreconditions.Allows(payload.Kind, payload.Params, target.PublicIp, allowlist))
                {
                    command.Status = "expired";
                    continue;
                }
                var windowsBlock = payload.Kind == ActionKinds.BlockIp && payload.Params.GetValueOrDefault("scope") == "windows-rdp";
                var infrastructure = ActionKinds.IsInfrastructure(payload.Kind);
                if (windowsBlock || infrastructure || MailFilterControl.Supports(payload.Kind) || payload.Kind is ActionKinds.CapSiteCpu or ActionKinds.QuarantineSiteFile or ActionKinds.RestoreSiteFile or
                    ActionKinds.RestrictVoiceTrunk or ActionKinds.RestoreVoiceTrunk)
                {
                    var action = await db.Actions.AsNoTracking().SingleOrDefaultAsync(a => a.Id == command.ActionId &&
                        a.ServerId == server.Id && a.Kind == payload.Kind, ct);
                    if (action is null || ((windowsBlock || infrastructure || MailFilterControl.Supports(payload.Kind)) && string.IsNullOrEmpty(action.ApprovedBy)) ||
                        !await ActionPreconditions.CanTargetAsync(db, action, ct))
                    {
                        command.Status = "expired";
                        continue;
                    }
                }
                if (ActionRisk.Classify(payload.Kind) is ActionRiskTier.Disruptive or ActionRiskTier.Destructive)
                {
                    var action = await db.Actions.SingleOrDefaultAsync(a => a.Id == command.ActionId &&
                        a.ServerId == server.Id && a.Kind == payload.Kind, ct);
                    if (action is null || string.IsNullOrEmpty(action.ApprovedBy))
                    {
                        command.Status = "expired";
                        if (action is { Status: ActionStatus.Queued } && command.FetchedAt is null)
                        {
                            action.Mode = ActionMode.Approval;
                            action.Status = ActionStatus.PendingApproval;
                            action.ExpiresAt = now.AddHours(24);
                            action.UpdatedAt = now;
                            db.AuditLog.Add(new AuditEntry
                            {
                                OrganizationId = server.OrganizationId, ActorType = "system", ActorId = "action-risk",
                                Verb = "action.approval_required", Target = $"action:{action.Id}",
                            });
                        }
                        continue;
                    }
                }
                if (payload.Version == 1)
                {
                    if (command.FetchedAt != null)
                    {
                        command.Status = "expired";
                        continue;
                    }
                    payload = payload with { Version = CommandSigner.ProtocolVersion,
                        ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(payload.ExpiresAt.ToUnixTimeSeconds()) };
                    command.Payload = AgentCommandPayloadJson.Serialize(payload);
                    command.Signature = signer.Sign(command.Id, command.ServerId, command.ActionId, payload);
                }
                if (!ActionPause.IsRecovery(payload.Kind) && payload.Kind != ActionKinds.RunCheck && command.FetchedAt is null)
                {
                    if (organizationBudget <= 0 || serverBudget <= 0) continue;
                    organizationBudget--;
                    serverBudget--;
                    command.EnforcementDeliveredAt = now;
                }
                ready.Add((command, payload));
            }

            foreach (var (command, _) in ready) { command.Status = "sent"; command.FetchedAt = now; }
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            if (deliveryTransaction is not null) await deliveryTransaction.CommitAsync(ct);
            if (ready.Count > 0 || now >= deadline)
            {
                return Results.Ok(ready.Select(x => new CommandDto(
                    x.Command.Id, x.Payload.Kind, x.Payload.Params, x.Payload.ExpiresAt, x.Command.Signature,
                    x.Payload.Version, x.Command.ServerId, x.Command.ActionId)));
            }
            db.ChangeTracker.Clear();
            await Task.Delay(1000, ct);
        }
    }

    private static async Task<IResult> AckCommandAsync(Guid id, CommandAck ack, HttpContext http, KellaDbContext db, CancellationToken ct)
    {
        var server = AgentAuthFilter.CurrentServer(http);
        var cmd = await db.AgentCommands.FirstOrDefaultAsync(c => c.Id == id && c.ServerId == server.Id, ct);
        if (cmd is null) return Results.NotFound();
        if (cmd.AckedAt.HasValue) return Results.NoContent();
        if (cmd.Status is not ("sent" or "expired") || cmd.FetchedAt is null) return Results.Conflict();

        cmd.Status = ack.Ok ? "succeeded" : "failed";
        cmd.AckedAt = DateTimeOffset.UtcNow;

        var action = await db.Actions.FirstOrDefaultAsync(a => a.Id == cmd.ActionId, ct);
        if (action is not null)
        {
            if (action.Kind == ActionKinds.RunCheck && ack.Output is not
                ("enabled" or "available" or "needs-configuration" or "unsupported" or "permission-denied" or "degraded"))
                ack = ack with { Output = "Diagnostic result unavailable." };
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
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            if (await db.AgentCommands.AnyAsync(c => c.Id == id && c.ServerId == server.Id && c.AckedAt != null, ct))
                return Results.NoContent();
            throw;
        }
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
