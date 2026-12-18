using Microsoft.EntityFrameworkCore;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Rules;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Kella.Infrastructure.Security;

namespace Kella.Api.Endpoints;

public sealed record OverviewDto(int ServersOnline, int ServersTotal, int Tenants, int OpenIncidents, int PendingApprovals, IReadOnlyList<IncidentListItem> ActiveIncidents, HourlyActivityDto Attacks, int CveExposures = 0);
public sealed record IncidentListItem(Guid Id, string Number, string Title, string Severity, string Status, DateTimeOffset OpenedAt, string Type,
    DateTimeOffset UpdatedAt, Guid? AssignedToId, DateTimeOffset? AcknowledgedAt, string PlainLine = "");
public sealed record ServerListItem(Guid Id, string Name, string? PublicIp, string Status, IReadOnlyList<string> Detected, IReadOnlyList<string> Guards, DateTimeOffset? LastSeenAt,
    IReadOnlyDictionary<string, string>? Capabilities = null, DateTimeOffset? LastHeartbeatAt = null,
    DateTimeOffset? PausedUntil = null, IReadOnlyList<string>? FailedServices = null,
    DateTimeOffset? ServicesCheckedAt = null, string? ContainersJson = null, DateTimeOffset? ContainersCheckedAt = null,
    string? SoftwareJson = null, DateTimeOffset? SoftwareCheckedAt = null,
    string? CveExposuresJson = null, DateTimeOffset? CveCheckedAt = null);
public sealed record EnrollmentKeyResponse(string Key, DateTimeOffset ExpiresAt, string InstallCommand, Guid Id);
public sealed record EnrollmentContextResponse(string? CurrentIp, IReadOnlyList<string> Allowlist);
public sealed record EnrollmentKeyInput(string[]? AllowlistEntries);
public sealed record PackageUpdateSummary(DateTimeOffset Ts, uint Total, uint Security);
public sealed record FileChangeItem(Guid Id, DateTimeOffset Ts, string Path, string Change, string? PreviousMode, string? Mode);
public sealed record MailActionRequest(string Kind, string? QueueId);
public sealed record ActionConfirmation(bool ConfirmDestructive);
public sealed record SiteWafRequest(Guid AssetId, string Mode);

/// <summary>Dashboard API (SPEC §14). Requires an authenticated organization on the request.</summary>
public static class DashboardEndpoints
{
    /// <summary>Failed login attempts stacked by where they hit: mail, servers (SSH/RDP) and voice.</summary>
    internal static readonly IReadOnlyList<HourlySeriesDefinition> AttackSeries =
    [
        new("mail", "Mail logins", [EventTypes.MailAuthFailed]),
        new("server", "SSH and RDP logins", [EventTypes.SshAuthFailed, EventTypes.WindowsRdpFailed]),
        new("voice", "SIP logins", [EventTypes.VoiceSipAuthFailed]),
    ];

    public static void MapDashboardEndpoints(this WebApplication app, bool requireAuth)
    {
        var g = app.MapGroup("/api").WithTags("Dashboard").AddEndpointFilter<RequireOrgFilter>();
        g.MapGet("/audit", async (KellaDbContext db, int? offset, Guid? incidentId, CancellationToken ct) =>
        {
            const int pageSize = 50;
            if (offset < 0) return Results.BadRequest();
            var query = db.AuditLog.AsNoTracking();
            if (incidentId is Guid incident)
            {
                var target = $"incident:{incident}";
                var actionTargets = db.Actions.Where(a => a.IncidentId == incident).Select(a => "action:" + a.Id.ToString());
                query = query.Where(a => a.Target == target || actionTargets.Contains(a.Target));
            }
            var entries = await query
                .OrderByDescending(a => a.Ts).ThenByDescending(a => a.Id)
                .Skip(offset ?? 0).Take(pageSize + 1)
                .Select(a => new { a.Id, a.Ts, a.ActorType, a.ActorId, a.Verb, a.Target })
                .ToListAsync(ct);
            return Results.Ok(new { Entries = entries.Take(pageSize), HasMore = entries.Count > pageSize });
        }).RequireAuthorization().AddEndpointFilter<AdminFilter>();
        if (requireAuth) g.RequireAuthorization();

        g.MapGet("/overview", async (KellaDbContext db, CancellationToken ct) =>
        {
            var servers = await db.Servers.ToListAsync(ct);
            var open = await db.Incidents.Where(i => i.Status != IncidentStatus.Resolved)
                .OrderByDescending(i => i.OpenedAt).Take(5).ToListAsync(ct);
            return new OverviewDto(
                servers.Count(s => s.Status == ServerStatus.Online),
                servers.Count,
                await db.Tenants.CountAsync(ct),
                await db.Incidents.CountAsync(i => i.Status != IncidentStatus.Resolved, ct),
                await db.Actions.CountAsync(a => a.Status == ActionStatus.PendingApproval, ct),
                open.Select(ToListItem).ToList(),
                await HourlyActivity.BuildAsync(db.Events.AsNoTracking(), AttackSeries, DateTimeOffset.UtcNow, ct),
                servers.Sum(s => Kella.Infrastructure.Monitoring.CveWatchService.ParseStored(s.CveExposuresJson).Count));
        });

        g.MapGet("/servers", async (KellaDbContext db, CancellationToken ct) =>
            (await db.Servers.OrderBy(s => s.Name).ToListAsync(ct))
                .Select(s => ToServerItem(s)));

        g.MapGet("/servers/{id:guid}", async (Guid id, KellaDbContext db, CancellationToken ct) =>
        {
            var s = await db.Servers.FirstOrDefaultAsync(s => s.Id == id, ct);
            return s is null ? Results.NotFound() : Results.Ok(ToServerItem(s));
        });

        g.MapGet("/servers/{id:guid}/metrics", async (Guid id, KellaDbContext db, CancellationToken ct) =>
        {
            if (!await db.Servers.AnyAsync(s => s.Id == id, ct)) return Results.NotFound();
            var now = DateTimeOffset.UtcNow;
            var start = now.AddHours(-24);
            var heartbeats = await db.Events.AsNoTracking()
                .Where(e => e.ServerId == id && e.Type == EventTypes.ServerHeartbeat && e.Ts >= start && e.Ts <= now)
                .OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id).Take(1440).ToListAsync(ct);
            heartbeats.Reverse();
            return Results.Ok(heartbeats.Select(HostMetrics.FromHeartbeat));
        });

        g.MapGet("/servers/{id:guid}/package-updates", async (Guid id, KellaDbContext db, CancellationToken ct) =>
        {
            if (!await db.Servers.AnyAsync(s => s.Id == id, ct)) return Results.NotFound();
            var report = await db.Events.AsNoTracking()
                .Where(e => e.ServerId == id && e.Type == EventTypes.PackageUpdates && e.Ts <= DateTimeOffset.UtcNow)
                .OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id).FirstOrDefaultAsync(ct);
            if (report is null || !report.Attrs.TryGetValue("total", out var rawTotal) ||
                !report.Attrs.TryGetValue("security", out var rawSecurity) ||
                !uint.TryParse(rawTotal, out var total) || !uint.TryParse(rawSecurity, out var security) || security > total)
                return Results.NoContent();
            return Results.Ok(new PackageUpdateSummary(report.Ts, total, security));
        });

        g.MapGet("/servers/{id:guid}/file-changes", async (Guid id, KellaDbContext db, CancellationToken ct) =>
        {
            if (!await db.Servers.AsNoTracking().AnyAsync(s => s.Id == id, ct)) return Results.NotFound();
            var now = DateTimeOffset.UtcNow;
            var cutoff = now.AddDays(-7);
            var entries = await db.Events.AsNoTracking()
                .Where(e => e.ServerId == id && e.Type == EventTypes.FileChanged && e.Ts >= cutoff && e.Ts <= now)
                .OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id)
                .Take(100).ToListAsync(ct);
            var changes = new List<FileChangeItem>(entries.Count);
            foreach (var entry in entries)
            {
                var change = entry.Attrs.GetValueOrDefault("change");
                if (entry.Attrs.GetValueOrDefault("path") is not { Length: > 0 } path ||
                    change is not ("created" or "modified" or "deleted" or "permissions")) continue;
                changes.Add(new FileChangeItem(entry.Id, entry.Ts, path, change,
                    entry.Attrs.GetValueOrDefault("previousMode"), entry.Attrs.GetValueOrDefault("mode")));
            }
            return Results.Ok(changes);
        });

        g.MapGet("/servers/{id:guid}/windows-activity", async (Guid id, KellaDbContext db, CancellationToken ct) =>
        {
            if (!await db.Servers.AnyAsync(s => s.Id == id, ct)) return Results.NotFound();
            var now = DateTimeOffset.UtcNow;
            var cutoff = now.AddDays(-7);
            var events = await db.Events.AsNoTracking().Where(e => e.ServerId == id && e.Ts >= cutoff && e.Ts <= now &&
                    (e.Type == EventTypes.WindowsRdpFailed || e.Type == EventTypes.WindowsRdpSucceeded ||
                     e.Type == EventTypes.WindowsActivity || e.Type == EventTypes.WindowsMalware))
                .OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id).Take(50)
                .Select(e => new { e.Id, e.Ts, e.Module, e.Type, e.Severity, e.SourceIp, e.Attrs })
                .ToListAsync(ct);
            return Results.Ok(events);
        });

        g.MapGet("/servers/{id:guid}/status-stream", async (Guid id, KellaDbContext db, Infrastructure.OrgContext org, HttpContext http, CancellationToken ct) =>
        {
            http.Response.Headers.ContentType = "text/event-stream";
            http.Response.Headers.CacheControl = "no-cache";
            http.Response.Headers.Connection = "keep-alive";

            await http.Response.Body.FlushAsync(ct);

            var deadline = DateTimeOffset.UtcNow.AddMinutes(5);
            while (!ct.IsCancellationRequested && DateTimeOffset.UtcNow < deadline)
            {
                if (org.OrganizationId is not Guid organizationId || !await db.IsOrganizationActiveAsync(organizationId, ct))
                    break;
                var s = await db.Servers.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct);
                if (s is null) break;

                // Emit status + detected services
                var payload = System.Text.Json.JsonSerializer.Serialize(new
                {
                    status = s.Status.ToString(),
                    detected = s.Detected,
                    guards = s.Guards,
                    lastSeenAt = s.LastSeenAt,
                });
                var line = $"data: {payload}\n\n";
                await http.Response.WriteAsync(line, ct);
                await http.Response.Body.FlushAsync(ct);

                if (s.Status == ServerStatus.Online && s.Guards.Count > 0) break;
                await Task.Delay(2000, ct);
            }
        });

        g.MapGroup("").AddEndpointFilter<ResponderFilter>().MapPost("/servers/{id:guid}/pause",
            async (Guid id, PauseInput input, KellaDbContext db, CancellationToken ct) =>
            {
                var server = await db.Servers.FirstOrDefaultAsync(x => x.Id == id, ct);
                if (server is null) return Results.NotFound();
                var minutes = input.Minutes ?? 60;
                server.PausedUntil = minutes <= 0 ? null
                    : DateTimeOffset.UtcNow.AddMinutes(Math.Min(minutes, 60 * 24 * 30));
                server.UpdatedAt = DateTimeOffset.UtcNow;
                db.AuditLog.Add(new AuditEntry
                {
                    OrganizationId = server.OrganizationId, ActorType = "user", ActorId = "dashboard",
                    Verb = minutes <= 0 ? "server.resumed" : "server.paused", Target = $"server:{server.Id}",
                });
                await db.SaveChangesAsync(ct);
                return Results.Ok(ToServerItem(server));
            });

        var writes = g.MapGroup("").AddEndpointFilter<ResponderFilter>();
        writes.MapGet("/servers/enrollment-keys/{id:guid}/server", async (Guid id, KellaDbContext db, CancellationToken ct) =>
        {
            if (!await db.EnrollmentKeys.AnyAsync(k => k.Id == id, ct)) return Results.NotFound();
            var metadata = System.Text.Json.JsonSerializer.Serialize(new { enrollmentKeyId = id });
            var enrollment = await db.AuditLog.AsNoTracking().Where(a => a.Verb == "server.enrolled" && a.DataJson == metadata)
                .OrderByDescending(a => a.Ts).FirstOrDefaultAsync(ct);
            if (enrollment is null || !Guid.TryParse(enrollment.ActorId, out var serverId)) return Results.NoContent();
            var server = await db.Servers.AsNoTracking().FirstOrDefaultAsync(s => s.Id == serverId, ct);
            return server is null ? Results.NoContent() : Results.Ok(new ServerListItem(server.Id, server.Name, server.PublicIp, server.Status.ToString(), server.Detected, server.Guards, server.LastSeenAt, server.Capabilities, server.LastHeartbeatAt));
        });
        writes.MapGet("/servers/enrollment-context", async (HttpContext http, KellaDbContext db, Infrastructure.OrgContext org, CancellationToken ct) =>
        {
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == org.OrganizationId, ct);
            var current = http.Connection.RemoteIpAddress;
            if (current?.IsIPv4MappedToIPv6 == true) current = current.MapToIPv4();
            return Results.Ok(new EnrollmentContextResponse(current?.ToString(),
                OrganizationIpAllowlist.Read(organization.Settings)));
        });
        writes.MapPost("/servers/enrollment-keys", async (EnrollmentKeyInput? input, HttpContext http, KellaDbContext db, Infrastructure.OrgContext org, IConfiguration cfg, PlanLimitService plans, CancellationToken ct) =>
        {
            // Direct-signup accounts must verify email before enrolling agents.
            if (Guid.TryParse(http.User.FindFirst("sub")?.Value, out var userId))
            {
                var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, ct);
                if (user is { EmailVerificationPending: true })
                    return Results.Problem("Verify your email before enrolling a server. " +
                        "Use the link we sent, or request a new one from the sign-in page.", statusCode: 403);
            }
            var check = await plans.CheckServerAsync(org.OrganizationId!.Value, ct);
            if (!check.Allowed) return PlanEndpoints.PlanLimitError(check);
            var requestedAllowlist = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var entry in input?.AllowlistEntries ?? [])
            {
                if (!OrganizationIpAllowlist.TryParse(entry?.Trim(), out var network))
                    return Results.Problem("Invalid allowlist IP address or CIDR network.", statusCode: 400);
                requestedAllowlist.Add(network.ToString());
            }
            if (requestedAllowlist.Count > OrganizationIpAllowlist.MaxEntries)
                return Results.Problem("Provide up to 256 allowlist IP addresses or CIDR networks.", statusCode: 400);
            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            var existingAllowlist = OrganizationIpAllowlist.Read(organization.Settings);
            var mergedAllowlist = existingAllowlist.Concat(requestedAllowlist)
                .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
            if (mergedAllowlist.Length > OrganizationIpAllowlist.MaxEntries)
                return Results.Problem("The organization allowlist would exceed 256 entries.", statusCode: 400);
            if (requestedAllowlist.Count > 0 && !existingAllowlist.SequenceEqual(mergedAllowlist))
            {
                if (http.User.FindFirst("role")?.Value is not ("Owner" or "Admin"))
                    return Results.Problem("Only an Owner or Admin can add enrollment IPs to the organization allowlist.", statusCode: 403);
                organization.Settings[OrganizationIpAllowlist.Setting] = string.Join(',', mergedAllowlist);
                TenantEndpoints.Audit(db, organization.Id, http, "actions.ip_allowlist_updated",
                    $"organization:{organization.Id}",
                    System.Text.Json.JsonSerializer.Serialize(new { entries = mergedAllowlist, source = "enrollment" }));
            }
            var key = Tokens.Create("kella_");
            var entity = new EnrollmentKey
            {
                OrganizationId = org.OrganizationId!.Value,
                KeyHash = Tokens.Hash(key),
                ExpiresAt = DateTimeOffset.UtcNow.AddHours(24),
                UsesLeft = 1,
            };
            db.EnrollmentKeys.Add(entity);
            await db.SaveChangesAsync(ct);
            var cloud = InstallEndpoints.PublicCloudUrl(cfg) ?? "https://your-kella-host";
            return Results.Ok(new EnrollmentKeyResponse(key, entity.ExpiresAt,
                InstallEndpoints.InstallCommand(cloud, key, mergedAllowlist), entity.Id));
        });

        g.MapGet("/incidents", async (KellaDbContext db, HttpContext http, string? status, string? type, Guid? serverId,
            string? severity, string? search, int? offset, int? limit, CancellationToken ct) =>
        {
            var access = DashboardScope.From(http);
            var q = db.Incidents.AsQueryable();
            if (access.WorkspaceId is Guid workspace) q = q.Where(i => i.WorkspaceId == workspace);
            if (access.TenantId is Guid tenant) q = q.Where(i => i.TenantId == tenant);
            if (serverId is Guid server) q = q.Where(i => i.ServerId == server);
            if (Enum.TryParse<IncidentStatus>(status, true, out var st)) q = q.Where(i => i.Status == st);
            if (Enum.TryParse<Severity>(severity, true, out var level)) q = q.Where(i => i.Severity == level);
            if (!string.IsNullOrWhiteSpace(search))
            {
                var term = search.Trim().ToLowerInvariant();
                if (term.Length > 120) return Results.BadRequest();
                if (term.StartsWith("inc-", StringComparison.Ordinal) && int.TryParse(term[4..], out var number))
                    q = q.Where(i => i.Number == number);
                else
                    q = q.Where(i => i.Title.ToLower().Contains(term) || i.Type.ToLower().Contains(term));
            }
            if (!string.IsNullOrWhiteSpace(type))
            {
                var family = type.Contains('.') ? type.Split('.')[0] : type;
                q = q.Where(i => i.Type == type || i.Type == family || i.Type.StartsWith(family + "."));
            }
            return Results.Ok((await q.OrderByDescending(i => i.OpenedAt).ThenByDescending(i => i.Id)
                .Skip(Math.Max(0, offset ?? 0)).Take(Math.Clamp(limit ?? 200, 1, 200)).ToListAsync(ct)).Select(ToListItem));
        }).WithMetadata(new ScopedDashboardRead());

        g.MapGet("/incidents/{id:guid}", async (Guid id, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            var access = DashboardScope.From(http);
            var query = db.Incidents.AsQueryable();
            if (access.WorkspaceId is Guid workspace) query = query.Where(i => i.WorkspaceId == workspace);
            if (access.TenantId is Guid tenant) query = query.Where(i => i.TenantId == tenant);
            var inc = await query.FirstOrDefaultAsync(i => i.Id == id, ct);
            if (inc is null) return Results.NotFound();
            if (access.Restricted)
                return Results.Ok(new { incident = ToListItem(inc), inc.Summary,
                    findings = Array.Empty<object>(), actions = Array.Empty<object>(), events = Array.Empty<object>() });
            var findings = await db.Findings.Where(f => f.IncidentId == id).OrderBy(f => f.FirstSeen).ToListAsync(ct);
            var actions = await db.Actions.Where(a => a.IncidentId == id).OrderBy(a => a.CreatedAt).ToListAsync(ct);

            // Related timeline events: events matching server/tenant and time window around incident
            var since = inc.OpenedAt.AddMinutes(-30);
            var until = (inc.ResolvedAt ?? DateTimeOffset.UtcNow).AddMinutes(15);
            var webSiteId = ActionPreconditions.TryIncidentAssetId(inc.Type, WebTrafficRule.RuleCode, out var siteId) ||
                ActionPreconditions.TryIncidentAssetId(inc.Type, WebMalwareRule.RuleCode, out siteId) ? siteId : (Guid?)null;
            var voiceTrunkId = ActionPreconditions.TryIncidentAssetId(inc.Type, TollFraudRule.RuleCode, out var trunkId) ||
                ActionPreconditions.TryIncidentAssetId(inc.Type, SipBruteForceRule.RuleCode, out trunkId) ? trunkId : (Guid?)null;
            var incidentAsset = webSiteId ?? voiceTrunkId;
            var events = await db.Events
                .Where(e => e.ServerId == inc.ServerId && e.TenantId == inc.TenantId && e.WorkspaceId == inc.WorkspaceId && e.Ts >= since && e.Ts <= until)
                .Where(e => !incidentAsset.HasValue || e.AssetId == incidentAsset)
                .OrderByDescending(e => e.Ts)
                .Take(50)
                .Select(e => new { e.Id, e.Ts, e.Module, e.Type, e.Severity, e.SourceIp, e.Attrs })
                .ToListAsync(ct);

            var actionResults = actions.Where(a => a.Kind is ActionKinds.BlockIp or ActionKinds.UnblockIp or
                    ActionKinds.HoldSender or ActionKinds.ReleaseSender or
                    ActionKinds.ResetMailboxPassword or ActionKinds.DeleteHeldMessages or
                    ActionKinds.CapSiteCpu or ActionKinds.RestoreSiteCpu or ActionKinds.EnableSiteWaf or ActionKinds.DisableSiteWaf or
                    ActionKinds.QuarantineSiteFile or ActionKinds.RestoreSiteFile or ActionKinds.RestrictVoiceTrunk or
                    ActionKinds.RestoreVoiceTrunk or ActionKinds.PauseContainer or ActionKinds.ResumeContainer or
                    ActionKinds.PauseRollout or ActionKinds.ResumeRollout)
                .ToDictionary(a => a.Id, a => ReadCommandResult(a.ResultJson));
            var actionTargets = actions.Select(a => $"action:{a.Id}").Append($"incident:{id}").ToArray();
            var history = await db.AuditLog.Where(a => actionTargets.Contains(a.Target))
                .OrderBy(a => a.Ts).ThenBy(a => a.Id).Select(a => new { a.Id, a.Ts, a.Verb, a.ActorId }).ToListAsync(ct);
            var canRespond = http.User.FindFirst("role")?.Value is "Owner" or "Admin" or "Responder";
            var notifications = await db.AlertDeliveries.Where(d => canRespond && d.IncidentId == id)
                .OrderByDescending(d => d.CreatedAt).Take(200)
                .Select(d => new { d.Id, d.Channel, d.Recipient, d.Status, d.ProviderOutcome, d.IsEscalation, d.Attempts, d.NextAttemptAt, d.CreatedAt, d.SentAt })
                .ToListAsync(ct);
            var actionRisks = actions.ToDictionary(a => a.Id, a => ActionRisk.Classify(a.Kind).ToString());
            var adminApprovalActions = actions.Where(a => ActionRisk.Classify(a.Kind) == ActionRiskTier.Destructive ||
                ActionKinds.IsInfrastructure(a.Kind) || a.Kind == ActionKinds.EnableSiteWaf).Select(a => a.Id).ToArray();
            var reversibleActions = actions.Where(a => a.Kind is ActionKinds.HoldSender or ActionKinds.BlockIp or
                ActionKinds.CapSiteCpu or ActionKinds.EnableSiteWaf or ActionKinds.QuarantineSiteFile or
                ActionKinds.RestrictVoiceTrunk or ActionKinds.PauseContainer or ActionKinds.PauseRollout).Select(a => a.Id).ToArray();
            // Risk Map context (GRAPH-ROADMAP G2.3, G3.4): tenant-impact line and the graph node to open.
            var graphEnabled = Kella.Infrastructure.Graph.GraphOptions.Enabled(await db.Organizations.AsNoTracking()
                .Where(o => o.Id == inc.OrganizationId).Select(o => o.Settings).SingleAsync(ct));
            var graphImpact = graphEnabled ? await new Kella.Infrastructure.Graph.GraphAnalysis(db).ImpactLineAsync(inc, ct) : null;
            var graphFocus = graphEnabled && inc.ServerId is Guid focusServer
                ? await db.GraphNodes.AsNoTracking().Where(n => n.Type == Kella.Core.Graph.GraphTypes.Nodes.Server &&
                    n.Key == focusServer.ToString("D")).Select(n => (Guid?)n.Id).FirstOrDefaultAsync(ct)
                : null;
            var graphSubgraph = findings.Select(f => f.Evidence.GetValueOrDefault("subgraph") ?? f.Evidence.GetValueOrDefault("attackerNode"))
                .Where(v => v is not null).SelectMany(v => v!.Split(',')).Distinct().ToArray();
            return Results.Ok(new { incident = ToListItem(inc), inc.Summary, findings, actions, actionResults, events, history, notifications, actionRisks, reversibleActions, adminApprovalActions,
                graph = graphEnabled ? new { impact = graphImpact, focus = graphFocus, highlight = graphSubgraph } : null,
                scope = new { inc.ServerId, inc.WorkspaceId, inc.TenantId, assetId = incidentAsset },
                webSiteId = inc.Type.StartsWith("web.spike:", StringComparison.Ordinal) ? webSiteId : null,
                voiceTrunkId = inc.Type.StartsWith("voice.toll_fraud:", StringComparison.Ordinal) ? voiceTrunkId : null });
        }).WithMetadata(new ScopedDashboardRead());

        writes.MapPost("/incidents/{id:guid}/site-waf", async (Guid id, SiteWafRequest request,
            KellaDbContext db, IConfiguration config, CloudflareSiteWaf waf, HttpContext http, CancellationToken ct) =>
        {
            var incident = await db.Incidents.AsNoTracking().SingleOrDefaultAsync(i => i.Id == id, ct);
            if (incident is null) return Results.NotFound();
            if (incident.Status == IncidentStatus.Resolved || incident.Type != $"web.spike:{request.AssetId:N}")
                return Results.Conflict();
            var findings = await db.Findings.AsNoTracking().Where(f => f.IncidentId == id && f.RuleCode == "web.spike")
                .Select(f => f.Evidence).ToListAsync(ct);
            if (findings.Any(f => f.GetValueOrDefault("classification") == "likely customer traffic"))
                return Results.Conflict();
            var asset = await db.Assets.AsNoTracking().SingleOrDefaultAsync(a => a.Id == request.AssetId &&
                a.ServerId == incident.ServerId && a.WorkspaceId == incident.WorkspaceId && a.TenantId == incident.TenantId &&
                a.Kind == AssetKind.Site, ct);
            if (asset?.ServerId is not Guid serverId) return Results.NotFound();
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == incident.OrganizationId, ct);
            if (ActionPause.IsPaused(organization) || RulePolicy.Resolve(organization.Settings, "web.spike",
                asset.WorkspaceId, asset.TenantId) is not (RulePolicy.Enforce or RulePolicy.ApprovalRequired)) return Results.Conflict();
            var target = CloudflareSiteWaf.ConfiguredTarget(config, asset, request.Mode);
            if (target is null) return Results.Conflict();
            await using var transaction = await IpActionGate.LockDeliveryAsync(db, incident.OrganizationId, ct);
            var existing = await db.Actions.AsNoTracking().Where(a => a.ServerId == serverId &&
                a.Kind == ActionKinds.EnableSiteWaf && (a.Status == ActionStatus.PendingApproval ||
                    a.Status == ActionStatus.Queued || a.Status == ActionStatus.Succeeded)).Select(a => a.Params).ToListAsync(ct);
            if (existing.Any(p => p.GetValueOrDefault("assetId") == asset.Id.ToString("D") &&
                p.GetValueOrDefault("mode") == request.Mode)) return Results.Conflict();
            try
            {
                if (await waf.ReadAsync(target, asset, ct)) return Results.Conflict();
            }
            catch (Exception ex) when (!ct.IsCancellationRequested &&
                ex is HttpRequestException or InvalidOperationException or System.Text.Json.JsonException or
                    KeyNotFoundException or OperationCanceledException)
            {
                return Results.Problem("Cloudflare rule could not be verified.", statusCode: 502);
            }
            var action = new KellaAction
            {
                OrganizationId = incident.OrganizationId, ServerId = serverId, IncidentId = id, Kind = ActionKinds.EnableSiteWaf,
                Mode = ActionMode.Approval, Status = ActionStatus.PendingApproval, ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30),
                RequestedBy = http.User.FindFirst("sub")?.Value ?? "system",
                Label = $"Enable Cloudflare {request.Mode} for {asset.Identifier} for 15 minutes",
                Params = new() { ["assetId"] = asset.Id.ToString("D"), ["site"] = asset.Identifier, ["mode"] = request.Mode,
                    ["zoneId"] = target.ZoneId, ["rulesetId"] = target.RulesetId, ["ruleId"] = target.RuleId }
            };
            db.Actions.Add(action);
            TenantEndpoints.Audit(db, action.OrganizationId, http, "action.requested", $"action:{action.Id}");
            await db.SaveChangesAsync(ct);
            if (transaction is not null) await transaction.CommitAsync(ct);
            return Results.Ok(new { action.Id });
        }).RequireAuthorization().AddEndpointFilter<AdminFilter>();

        writes.MapPost("/actions/{id:guid}/mail-remediation", async (Guid id, MailActionRequest request,
            KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            var hold = await db.Actions.AsNoTracking().SingleOrDefaultAsync(a => a.Id == id, ct);
            if (hold is null) return Results.NotFound();
            if (hold.Kind != ActionKinds.HoldSender || hold.Status != ActionStatus.Succeeded ||
                !hold.Params.TryGetValue("sender", out var sender)) return Results.Conflict();
            if (request.Kind is not (ActionKinds.ResetMailboxPassword or ActionKinds.DeleteHeldMessages))
                return Results.BadRequest();
            var parameters = new Dictionary<string, string> { ["sender"] = sender };
            if (request.Kind == ActionKinds.DeleteHeldMessages) parameters["queueId"] = request.QueueId ?? "";
            if (!ActionPreconditions.Allows(request.Kind, parameters)) return Results.BadRequest();
            await using var transaction = await IpActionGate.LockServerAsync(db, hold.ServerId, ct);
            var pending = await db.Actions.AsNoTracking().Where(a => a.IncidentId == hold.IncidentId &&
                a.ServerId == hold.ServerId && a.Kind == request.Kind &&
                (a.Status == ActionStatus.PendingApproval || a.Status == ActionStatus.Queued || a.Status == ActionStatus.Sent))
                .ToListAsync(ct);
            var existing = pending.FirstOrDefault(a => a.Params.Count == parameters.Count &&
                parameters.All(p => a.Params.GetValueOrDefault(p.Key) == p.Value));
            if (existing is not null) return Results.Ok(new { existing.Id });
            var action = new KellaAction
            {
                OrganizationId = hold.OrganizationId, ServerId = hold.ServerId, IncidentId = hold.IncidentId,
                Kind = request.Kind, Params = parameters, Mode = ActionMode.Approval, Status = ActionStatus.PendingApproval,
                RequestedBy = http.User.FindFirst("sub")?.Value ?? "system", ExpiresAt = DateTimeOffset.UtcNow.AddHours(24),
                Label = request.Kind == ActionKinds.ResetMailboxPassword
                    ? $"Reset access for {sender}" : $"Purge held message {request.QueueId} for {sender}"
            };
            if (!await ActionPreconditions.CanTargetAsync(db, action, ct)) return Results.Conflict();
            db.Actions.Add(action);
            db.AuditLog.Add(new AuditEntry
            {
                OrganizationId = hold.OrganizationId, ActorType = "user", ActorId = action.RequestedBy,
                Verb = "action.requested", Target = $"action:{action.Id}",
            });
            await db.SaveChangesAsync(ct);
            if (transaction is not null) await transaction.CommitAsync(ct);
            return Results.Ok(new { action.Id });
        }).RequireAuthorization().AddEndpointFilter<AdminFilter>();

        writes.MapPost("/actions/{id:guid}/approve", async (Guid id, ActionConfirmation? confirmation,
            KellaDbContext db, HttpContext http, CommandSigner signer, CancellationToken ct) =>
        {
            var action = await db.Actions.FirstOrDefaultAsync(a => a.Id == id, ct);
            if (action is null) return Results.NotFound();
            if (action.Status == ActionStatus.Expired) return Results.StatusCode(410);
            if (action.Status != ActionStatus.PendingApproval) return Results.Problem("Action is not waiting for approval.", statusCode: 409);
            if (ActionRisk.Classify(action.Kind) == ActionRiskTier.Destructive &&
                (http.User.FindFirst("role")?.Value is not ("Owner" or "Admin") || confirmation?.ConfirmDestructive != true))
                return Results.Problem("An Owner or Admin must explicitly confirm this action.", statusCode: 403);
            if (action.ExpiresAt <= DateTimeOffset.UtcNow) return await RejectOrExpireAsync(action, db, http, ct);
            if (ActionKinds.IsInfrastructure(action.Kind) && http.User.FindFirst("role")?.Value is not ("Owner" or "Admin"))
                return Results.Forbid();
            if (MailFilterControl.Supports(action.Kind) && http.User.FindFirst("role")?.Value is not ("Owner" or "Admin"))
                return Results.Forbid();
            if (action.Kind == ActionKinds.EnableSiteWaf)
            {
                if (http.User.FindFirst("role")?.Value is not ("Owner" or "Admin")) return Results.Forbid();
                if (await ActionPause.IsPausedAsync(db, action.OrganizationId, ct)) return Results.Conflict();
                if (!await db.Incidents.AnyAsync(i => i.Id == action.IncidentId && i.Status != IncidentStatus.Resolved, ct))
                    return Results.Conflict();
                action.Status = ActionStatus.Queued;
                action.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(15);
                action.ApprovedBy = http.User.FindFirst("sub")?.Value ?? "system";
                TenantEndpoints.Audit(db, action.OrganizationId, http, "action.approved", $"action:{action.Id}");
                try { await db.SaveChangesAsync(ct); }
                catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
                return Results.NoContent();
            }
            if (!await ActionPreconditions.CanTargetAsync(db, action, ct))
                return Results.Problem("Action preconditions are not met.", statusCode: 409);
            if (!ActionPause.IsRecovery(action.Kind) && await ActionPause.IsPausedAsync(db, action.OrganizationId, ct))
                return Results.Problem("Actions are paused for this organization.", statusCode: 409);
            await using var ipTransaction = action.Kind == ActionKinds.BlockIp
                ? await IpActionGate.LockServerAsync(db, action.ServerId, ct) : null;
            if (action.Kind == ActionKinds.BlockIp && action.Params.TryGetValue("ip", out var targetIp) &&
                await IpActionGate.HasPendingUnblockAsync(db, action.ServerId, targetIp, ct))
                return Results.Conflict();

            action.Status = ActionStatus.Queued;
            action.ApprovedBy = http.User.FindFirst("sub")?.Value ?? "system";
            db.AgentCommands.Add(AgentCommands.Queue(
                signer,
                action.ServerId,
                action.Id,
                action.Kind,
                action.Params.Where(p => action.Kind != ActionKinds.RestoreSiteFile || p.Key != "revertsActionId")
                    .ToDictionary(p => p.Key, p => p.Value),
                DateTimeOffset.UtcNow.AddMinutes(10)));
            db.AuditLog.Add(new AuditEntry
            {
                OrganizationId = action.OrganizationId, ActorType = "user", ActorId = action.ApprovedBy,
                Verb = "action.approved", Target = $"action:{action.Id}",
            });
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            if (ipTransaction is not null) await ipTransaction.CommitAsync(ct);
            return Results.NoContent();
        });

        writes.MapPost("/actions/{id:guid}/reject", async (Guid id, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            var action = await db.Actions.SingleOrDefaultAsync(a => a.Id == id, ct);
            if (action is null) return Results.NotFound();
            if (action.Status == ActionStatus.Rejected) return Results.NoContent();
            if (action.Status == ActionStatus.Expired) return Results.StatusCode(410);
            if (action.Status != ActionStatus.PendingApproval) return Results.Conflict();
            return await RejectOrExpireAsync(action, db, http, ct);
        });

        writes.MapPost("/actions/{id:guid}/revert", async (Guid id, KellaDbContext db, HttpContext http, CommandSigner signer,
            SenderReleaseService releases, CancellationToken ct) =>
        {
            var action = await db.Actions.SingleOrDefaultAsync(a => a.Id == id, ct);
            if (action is null) return Results.NotFound();
            if (action.Status == ActionStatus.Reverted) return Results.NoContent();
            if (action.Status != ActionStatus.Succeeded) return Results.Conflict();
            var actor = http.User.FindFirst("sub")?.Value ?? "system";
            if (action.Kind == ActionKinds.HoldSender)
                return await releases.QueueForActionAsync(id, "user", actor, "dashboard", ct) > 0
                    ? Results.NoContent() : Results.Conflict();
            if (action.Kind == ActionKinds.EnableSiteWaf)
            {
                if (http.User.FindFirst("role")?.Value is not ("Owner" or "Admin")) return Results.Forbid();
                await using var transaction = await IpActionGate.LockDeliveryAsync(db, action.OrganizationId, ct);
                await db.Entry(action).ReloadAsync(ct);
                if (action.Status != ActionStatus.Succeeded) return Results.Conflict();
                action.ExpiresAt = DateTimeOffset.UtcNow;
                TenantEndpoints.Audit(db, action.OrganizationId, http, "action.revert_requested", $"action:{id}");
                await db.SaveChangesAsync(ct);
                if (transaction is not null) await transaction.CommitAsync(ct);
                return Results.NoContent();
            }
            if (action.Kind == ActionKinds.CapSiteCpu)
            {
                await using var transaction = await IpActionGate.LockServerAsync(db, action.ServerId, ct);
                await db.Entry(action).ReloadAsync(ct);
                if (action.Status != ActionStatus.Succeeded) return Results.Conflict();
                if (!ActionPreconditions.Allows(action.Kind, action.Params)) return Results.Conflict();
                var restore = new KellaAction
                {
                    OrganizationId = action.OrganizationId, ServerId = action.ServerId, IncidentId = action.IncidentId,
                    Kind = ActionKinds.RestoreSiteCpu, Status = ActionStatus.Queued, Mode = ActionMode.Approval,
                    RequestedBy = actor, ApprovedBy = actor, Label = "Restore site CPU quota",
                    Params = new(action.Params) { ["revertsActionId"] = id.ToString() }
                };
                var queued = await db.Actions.AsNoTracking().Where(a => a.ServerId == action.ServerId &&
                    a.Kind == ActionKinds.RestoreSiteCpu && (a.Status == ActionStatus.Queued || a.Status == ActionStatus.Sent))
                    .Select(a => a.Params).ToListAsync(ct);
                if (queued.Any(p => p.GetValueOrDefault("revertsActionId") == id.ToString())) return Results.Conflict();
                db.Actions.Add(restore);
                db.AgentCommands.Add(AgentCommands.Queue(signer, restore.ServerId, restore.Id, restore.Kind,
                    action.Params, DateTimeOffset.UtcNow.AddMinutes(10)));
                TenantEndpoints.Audit(db, action.OrganizationId, http, "action.revert_requested", $"action:{id}");
                await db.SaveChangesAsync(ct);
                if (transaction is not null) await transaction.CommitAsync(ct);
                return Results.NoContent();
            }
            if (action.Kind != ActionKinds.BlockIp || !action.Params.TryGetValue("ip", out var ip) ||
                !System.Net.IPAddress.TryParse(ip, out var blockedIp))
                return Results.Conflict();
            await using var ipTransaction = await IpActionGate.LockServerAsync(db, action.ServerId, ct);
            if (await IpActionGate.HasPendingUnblockAsync(db, action.ServerId, ip, ct)) return Results.Conflict();

            var revertId = new Guid(System.Security.Cryptography.SHA256.HashData(
                System.Text.Encoding.UTF8.GetBytes($"revert:{id:D}")).AsSpan(0, 16));
            var revert = await db.Actions.SingleOrDefaultAsync(a => a.Id == revertId, ct);
            if (revert is not null && (revert.Status != ActionStatus.Failed ||
                !await db.AgentCommands.AnyAsync(c => c.ActionId == revertId && c.ServerId == action.ServerId &&
                    c.Status == "failed" && c.AckedAt != null, ct)))
                return Results.Conflict();
            var laterBlocks = await db.Actions.AsNoTracking().Where(a => a.ServerId == action.ServerId &&
                a.Kind == ActionKinds.BlockIp && a.Id != id &&
                (a.Status == ActionStatus.Queued || a.Status == ActionStatus.Sent ||
                    (a.Status == ActionStatus.Succeeded && (a.ExecutedAt ?? a.CreatedAt) >= (action.ExecutedAt ?? action.CreatedAt))))
                .ToListAsync(ct);
            if (laterBlocks.Any(a => a.Params.TryGetValue("ip", out var laterIp) &&
                System.Net.IPAddress.TryParse(laterIp, out var parsed) && parsed.Equals(blockedIp)))
                return Results.Conflict();

            var parameters = new Dictionary<string, string> { ["ip"] = ip };
            var retry = revert is not null;
            if (revert is null)
            {
                revert = new KellaAction
                {
                    Id = revertId, OrganizationId = action.OrganizationId, ServerId = action.ServerId,
                    IncidentId = action.IncidentId, Kind = ActionKinds.UnblockIp, Mode = ActionMode.Approval,
                    Params = new(parameters) { ["revertsActionId"] = id.ToString() },
                };
                db.Actions.Add(revert);
            }
            var now = DateTimeOffset.UtcNow;
            revert.Status = ActionStatus.Queued;
            revert.RequestedBy = actor;
            revert.ApprovedBy = actor;
            revert.UpdatedAt = now;
            revert.ExecutedAt = null;
            revert.ResultJson = null;
            var command = AgentCommands.Queue(signer, revert.ServerId, revert.Id, revert.Kind, parameters, now.AddMinutes(10));
            db.AgentCommands.Add(command);
            TenantEndpoints.Audit(db, action.OrganizationId, http, retry ? "action.revert_retried" : "action.revert_requested", $"action:{id}",
                System.Text.Json.JsonSerializer.Serialize(new { revertActionId = revert.Id, commandId = command.Id }));
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            catch (DbUpdateException ex) when (ex.InnerException is Npgsql.PostgresException { SqlState: Npgsql.PostgresErrorCodes.UniqueViolation })
            {
                return Results.Conflict();
            }
            if (ipTransaction is not null) await ipTransaction.CommitAsync(ct);
            return Results.NoContent();
        });

        writes.MapPost("/actions/{id:guid}/release", async (Guid id, KellaDbContext db, HttpContext http, SenderReleaseService releases, CancellationToken ct) =>
        {
            var hold = await db.Actions.FirstOrDefaultAsync(a => a.Id == id, ct);
            if (hold is null) return Results.NotFound();
            if (hold.Kind != ActionKinds.HoldSender)
                return Results.Problem("Only hold_sender actions can be released.", statusCode: 409);
            if (hold.Status is not (ActionStatus.Queued or ActionStatus.Sent or ActionStatus.Succeeded))
                return Results.Problem("This sender is not currently held.", statusCode: 409);

            var actor = http.User.FindFirst("sub")?.Value ?? "system";
            var queued = await releases.QueueForActionAsync(id, "user", actor, "dashboard", ct);
            return queued == 0
                ? Results.Problem("A release is already queued for this sender.", statusCode: 409)
                : Results.NoContent();
        });
    }

    private static async Task<IResult> RejectOrExpireAsync(KellaAction action, KellaDbContext db, HttpContext http, CancellationToken ct)
    {
        var expired = action.ExpiresAt <= DateTimeOffset.UtcNow;
        action.Status = expired ? ActionStatus.Expired : ActionStatus.Rejected;
        action.UpdatedAt = DateTimeOffset.UtcNow;
        TenantEndpoints.Audit(db, action.OrganizationId, http, expired ? "action.expired" : "action.rejected", $"action:{action.Id}");
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
        return expired ? Results.StatusCode(410) : Results.NoContent();
    }

    private static string? ReadCommandResult(string? json)
    {
        if (string.IsNullOrEmpty(json)) return null;
        try
        {
            var output = System.Text.Json.JsonSerializer.Deserialize<CommandAck>(json)?.Output;
            return string.IsNullOrWhiteSpace(output) ? null : output[..Math.Min(output.Length, 512)];
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
    }

    private static ServerListItem ToServerItem(Server s) => new(s.Id, s.Name, s.PublicIp,
        s.Status.ToString(), s.Detected, s.Guards, s.LastSeenAt, s.Capabilities, s.LastHeartbeatAt,
        s.PausedUntil, s.FailedServices, s.ServicesCheckedAt, s.ContainersJson, s.ContainersCheckedAt,
        s.SoftwareJson, s.SoftwareCheckedAt, s.CveExposuresJson, s.CveCheckedAt);

    private static IncidentListItem ToListItem(Incident i) =>
        new(i.Id, $"INC-{i.Number}", i.Title, i.Severity.ToString(), i.Status.ToString(), i.OpenedAt, i.Type,
            i.UpdatedAt, i.AssignedToId, i.AcknowledgedAt, Kella.Core.IncidentPlainLine.Describe(i));
}

public sealed class RequireOrgFilter(Infrastructure.OrgContext org) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        if (org.OrganizationId is null) return Results.Unauthorized();
        if (DashboardScope.From(ctx.HttpContext).Restricted &&
            ctx.HttpContext.GetEndpoint()?.Metadata.GetMetadata<ScopedDashboardRead>() is null)
            return Results.Problem("This endpoint requires organization-wide access.", statusCode: 403);
        return await next(ctx);
    }
}
