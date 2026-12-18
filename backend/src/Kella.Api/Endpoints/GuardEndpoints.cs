using Kella.Core;
using Kella.Core.Actions;
using Kella.Core.Rules;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public sealed record AlertRouteInput(string Severity, List<string> Channels);
public sealed record AlertSettingsInput(List<AlertRouteInput> Routes);
public sealed record MailSendingIpInput(string? Address);
public sealed record MailCampaignInput(Guid WorkspaceId, Guid TenantId, DateTimeOffset SentAt);

public static class GuardEndpoints
{
    private static string MailVersionStatus(string? version, string testedVersion)
    {
        if (string.IsNullOrEmpty(version)) return "Unverified";
        return version == testedVersion ? "Version probe verified in fixture" : "Outside tested fixture";
    }

    public static void MapGuardEndpoints(this WebApplication app, bool requireAuth)
    {
        var g = app.MapGroup("/api").AddEndpointFilter<RequireOrgFilter>();
        if (requireAuth) g.RequireAuthorization();
        g.MapGet("/guards/{module}", async (string module, KellaDbContext db, OrgContext org, HttpContext http,
            IConfiguration config, CancellationToken ct) =>
        {
            if (module is not ("mail" or "web" or "voice")) return Results.NotFound();
            var access = DashboardScope.From(http);
            var since = DateTimeOffset.UtcNow.AddHours(-24);
            var events = await db.Events.AsNoTracking().Where(e => e.Module == module && e.Ts >= since)
                .Where(e => (!access.WorkspaceId.HasValue || e.WorkspaceId == access.WorkspaceId) &&
                    (!access.TenantId.HasValue || e.TenantId == access.TenantId))
                .OrderByDescending(e => e.Ts).Take(200).ToListAsync(ct);
            var hourly = await HourlyActivity.BuildAsync(db.Events.AsNoTracking().Where(e => e.Module == module)
                .Where(e => (!access.WorkspaceId.HasValue || e.WorkspaceId == access.WorkspaceId) &&
                    (!access.TenantId.HasValue || e.TenantId == access.TenantId)),
                GuardHourlySeries(module), DateTimeOffset.UtcNow, ct);
            var incidents = await db.Incidents.AsNoTracking().Where(i => (i.Type == module || i.Type.StartsWith(module + ".")) && i.Status != IncidentStatus.Resolved)
                .Where(i => (!access.WorkspaceId.HasValue || i.WorkspaceId == access.WorkspaceId) &&
                    (!access.TenantId.HasValue || i.TenantId == access.TenantId))
                .OrderByDescending(i => i.OpenedAt).Take(50).ToListAsync(ct);
            var assets = await db.Assets.AsNoTracking().Where(a =>
                module == "mail" ? a.Kind == AssetKind.Mailbox || a.Kind == AssetKind.Domain :
                a.Kind == (module == "web" ? AssetKind.Site : AssetKind.SipTrunk))
                .Where(a => (!access.WorkspaceId.HasValue || a.WorkspaceId == access.WorkspaceId) &&
                    (!access.TenantId.HasValue || a.TenantId == access.TenantId)).ToListAsync(ct);
            var servers = access.Restricted ? [] : await db.Servers.AsNoTracking().ToListAsync(ct);
            var reputation = module == "mail" && !access.Restricted ? await db.IpReputations.AsNoTracking().ToListAsync(ct) : [];
            var mailSettings = module == "mail" && !access.Restricted
                ? await db.Organizations.AsNoTracking().Where(o => o.Id == org.OrganizationId)
                    .Select(o => o.Settings).SingleOrDefaultAsync(ct)
                : null;
            var confirmedAddresses = servers.Where(s => s.Status != ServerStatus.Disabled)
                .Select(s => mailSettings?.GetValueOrDefault(MailSendingAddress.Key(s.Id)))
                .Where(address => address is not null).ToHashSet(StringComparer.Ordinal);
            reputation = reputation.Where(row => confirmedAddresses.Contains(row.Ip)).ToList();
            var reputationHistory = module == "mail" && !access.Restricted
                ? (await db.IpReputationChecks.AsNoTracking().OrderByDescending(c => c.LastSeenAt).Take(200).ToListAsync(ct))
                    .Where(c => confirmedAddresses.Contains(c.Ip))
                    .Select(c => new { c.Id, c.Ip, c.Source, c.Status, c.ReturnCode, c.FirstSeenAt, c.LastSeenAt }).ToList()
                : [];
            var spamhausConfigured = !string.IsNullOrWhiteSpace(config["Kella:Mail:SpamhausDqsKey"]);
            var queueHistory = module == "mail" && !access.Restricted
                ? await db.Events.AsNoTracking().Where(e => e.Type == EventTypes.MailQueueSize && e.Ts >= since)
                    .OrderByDescending(e => e.Ts).Take(500)
                    .Select(e => new { e.Id, e.ServerId, e.Ts, e.Attrs }).ToListAsync(ct)
                : [];
            var pendingActions = module is "mail" or "voice"
                ? await db.Actions.AsNoTracking().Where(a => a.Status == ActionStatus.PendingApproval &&
                        db.Incidents.Any(i => i.Id == a.IncidentId && (i.Type == module || i.Type.StartsWith(module + ".")) &&
                            (!access.WorkspaceId.HasValue || i.WorkspaceId == access.WorkspaceId) &&
                            (!access.TenantId.HasValue || i.TenantId == access.TenantId)))
                    .OrderByDescending(a => a.CreatedAt).Take(50)
                    .Select(a => new { a.Id, a.IncidentId, a.Label, a.Kind, a.CreatedAt }).ToListAsync(ct)
                : [];
            var customerIds = assets.Select(a => a.TenantId).Where(id => id.HasValue).Distinct().ToArray();
            var customers = module is "mail" or "web" or "voice" ? await db.Tenants.AsNoTracking().Where(t => customerIds.Contains(t.Id))
                .Select(t => new { t.Id, t.Name }).ToListAsync(ct) : [];
            var webSites = new List<object>();
            if (module == "web")
            {
                foreach (var site in assets.OrderBy(a => a.Identifier).Take(100))
                {
                    var assigned = db.Events.AsNoTracking().Where(e => e.AssetId == site.Id && e.ServerId == site.ServerId &&
                        e.WorkspaceId == site.WorkspaceId && e.TenantId == site.TenantId);
                    var source = await assigned.Where(e => e.Type == EventTypes.WebSourceStatus)
                        .OrderByDescending(e => e.Ts).FirstOrDefaultAsync(ct);
                    var scan = await assigned.Where(e => e.Type == EventTypes.WebMalwareScan)
                        .OrderByDescending(e => e.Ts).FirstOrDefaultAsync(ct);
                    var traffic = await assigned.Where(e => e.Type == EventTypes.WebRequestSummary && e.Ts >= since)
                        .OrderByDescending(e => e.Ts).Take(1).Select(e => new { e.Ts, e.Attrs }).ToListAsync(ct);
                    var wafModes = access.Restricted ? [] : new[] { "challenge", "rate-limit" }
                        .Where(mode => CloudflareSiteWaf.ConfiguredTarget(config, site, mode) is not null)
                        .ToArray();
                    webSites.Add(new { site.Id, site.Identifier, site.TenantId, site.ServerId, source, scan, traffic, wafModes });
                }
            }
            var voiceTrunks = new List<object>();
            if (module == "voice")
            {
                var assetIds = assets.Select(asset => asset.Id).ToArray();
                var restrictions = await db.Actions.AsNoTracking().Where(a => a.Kind == ActionKinds.RestrictVoiceTrunk &&
                    a.Status == ActionStatus.Succeeded && db.Incidents.Any(i => i.Id == a.IncidentId &&
                        (!access.WorkspaceId.HasValue || i.WorkspaceId == access.WorkspaceId) &&
                        (!access.TenantId.HasValue || i.TenantId == access.TenantId)))
                    .Select(a => new { a.ServerId, a.Params }).ToListAsync(ct);
                var restrictedTrunks = restrictions.Select(row => (row.ServerId, row.Params.GetValueOrDefault("trunk"))).ToHashSet();
                var callRows = await db.Events.AsNoTracking().Where(e => e.AssetId != null && assetIds.Contains(e.AssetId.Value) &&
                    (!access.WorkspaceId.HasValue || e.WorkspaceId == access.WorkspaceId) &&
                    (!access.TenantId.HasValue || e.TenantId == access.TenantId) && e.Ts >= since &&
                    (e.Type == EventTypes.VoiceCallStarted || e.Type == EventTypes.VoiceCallEnded))
                    .OrderByDescending(e => e.Ts).Take(2001).ToListAsync(ct);
                var perTrunk = callRows.Take(2000).ToLookup(e => e.AssetId);
                foreach (var trunk in assets.OrderBy(a => a.Identifier).Take(100))
                {
                    var calls = perTrunk[trunk.Id].Where(e => e.ServerId == trunk.ServerId && e.WorkspaceId == trunk.WorkspaceId &&
                        e.TenantId == trunk.TenantId).ToArray();
                    var ended = calls.Where(e => e.Type == EventTypes.VoiceCallEnded)
                        .Where(e => e.Attrs.ContainsKey("callId")).ToLookup(e => e.Attrs["callId"]);
                    var started = calls.Where(e => e.Type == EventTypes.VoiceCallStarted).ToArray();
                    var boundaries = started.Select(start => (Start: start.Ts,
                            End: ended[start.Attrs.GetValueOrDefault("callId") ?? ""].Where(e => e.Ts >= start.Ts)
                                .Select(e => (DateTimeOffset?)e.Ts).Min()))
                        .Where(call => call.End > call.Start)
                        .SelectMany(call => new[] { (At: call.Start, Change: 1), (At: call.End!.Value, Change: -1) });
                    var peak = 0;
                    var current = 0;
                    foreach (var boundary in boundaries.OrderBy(b => b.At).ThenBy(b => b.Change))
                        peak = Math.Max(peak, current += boundary.Change);
                    voiceTrunks.Add(new { trunk.Id, trunk.Identifier, trunk.TenantId, trunk.ServerId,
                        observedStarts = started.Length, observedEnds = ended.Count,
                        unmatchedStarts = started.Count(e => e.Attrs.GetValueOrDefault("callId") is { } call && !ended.Contains(call)),
                        peakMatchedConcurrency = peak,
                        hasRecordedRestriction = trunk.ServerId is Guid serverId && restrictedTrunks.Contains((serverId, trunk.Identifier)),
                        capped = callRows.Count > 2000, lastActivity = calls.FirstOrDefault()?.Ts });
                }
            }
            var authEvidence = module == "mail"
                ? events.Where(e => ((e.Type is EventTypes.MailAuthFailed or EventTypes.MailAuthSucceeded) &&
                    !string.IsNullOrWhiteSpace(e.Attrs.GetValueOrDefault("user"))) ||
                    (e.Type == EventTypes.MailMessageQueued && e.Attrs.GetValueOrDefault("authenticated") == "true" &&
                    !string.IsNullOrWhiteSpace(e.Attrs.GetValueOrDefault("sasl_username"))))
                    .ToLookup(e => e.ServerId)
                : null;
            return Results.Ok(new { events, hourly, incidents, assets, customers, webSites, voiceTrunks, reputation, reputationHistory,
                spamhausConfigured, queueHistory, pendingActions, restricted = access.Restricted,
                servers = servers.Where(s => s.Guards.Contains(module, StringComparer.OrdinalIgnoreCase)).Select(s => new
            {
                s.Id, s.Name, s.Status,
                voiceSetup = module == "voice" ? new
                {
                    s.Detected, version = s.Capabilities.GetValueOrDefault("version.asterisk") ?? s.Capabilities.GetValueOrDefault("version.freeswitch"),
                    securityLog = s.Capabilities.GetValueOrDefault("source.voice_security"),
                    callLog = s.Capabilities.GetValueOrDefault("source.voice_calls"),
                    eventSocket = s.Capabilities.GetValueOrDefault("source.voice_event_socket"),
                    trunkControl = s.Capabilities.GetValueOrDefault("executor.voice_trunk")
                } : null,
                mailSetup = module == "mail" ? new
                {
                    s.Detected,
                    postfixVersion = s.Capabilities.GetValueOrDefault("version.postfix"),
                    dovecotVersion = s.Capabilities.GetValueOrDefault("version.dovecot"),
                    postfixVersionStatus = MailVersionStatus(s.Capabilities.GetValueOrDefault("version.postfix"), "3.7.11"),
                    dovecotVersionStatus = MailVersionStatus(s.Capabilities.GetValueOrDefault("version.dovecot"), "2.3.19.1"),
                    postfixConfig = s.Capabilities.GetValueOrDefault("service.postfix.active_config_file"),
                    dovecotConfig = s.Capabilities.GetValueOrDefault("service.dovecot.active_config_file"),
                    logSource = s.Capabilities.GetValueOrDefault("source.mail_log"),
                    authIdentityObservedAt = authEvidence?[s.Id].FirstOrDefault()?.Ts,
                    reportedPublicIp = s.PublicIp,
                    smtpSendingIp = mailSettings?.GetValueOrDefault(MailSendingAddress.Key(s.Id)),
                    smtpBindV4 = s.Capabilities.GetValueOrDefault("ip.postfix.smtp_bind_v4"),
                    smtpBindV6 = s.Capabilities.GetValueOrDefault("ip.postfix.smtp_bind_v6"),
                } : null,
            }), since });
        }).WithMetadata(new ScopedDashboardRead());
        g.MapGet("/settings/alerts", async (KellaDbContext db, CancellationToken ct) =>
        {
            var saved = await db.AlertRoutes.AsNoTracking().ToListAsync(ct);
            string[] Defaults(Severity severity) => severity switch { Severity.Info => ["dashboard"], Severity.Warning => ["dashboard", "telegram", "slack", "discord", "teams", "googlechat", "webhook"], Severity.Critical => ["dashboard", "telegram", "email", "whatsapp", "slack", "discord", "teams", "googlechat", "pagerduty", "opsgenie", "webhook"], _ => ["dashboard", "telegram", "email", "whatsapp", "voice", "slack", "discord", "teams", "googlechat", "pagerduty", "opsgenie", "webhook"] };
            var routes = Enum.GetValues<Severity>().Select(s => new AlertRouteInput(s.ToString(), saved.FirstOrDefault(r => r.Severity == s)?.Channels ?? Defaults(s).ToList()));
            return Results.Ok(new { routes, supportedChannels = new[] { "dashboard", "telegram", "email", "whatsapp", "voice", "slack", "discord", "teams", "googlechat", "pagerduty", "opsgenie", "webhook" } });
        });
        var admin = g.MapGroup("").AddEndpointFilter<AdminFilter>();
        admin.MapGroup("").RequireAuthorization().MapNotificationSettings();
        admin.MapPost("/guards/web/findings/{id:guid}/quarantine", async (Guid id, KellaDbContext db, HttpContext http,
            CancellationToken ct) =>
        {
            var finding = await db.Findings.AsNoTracking()
                .SingleOrDefaultAsync(f => f.Id == id && f.RuleCode == WebMalwareRule.RuleCode, ct);
            if (finding?.IncidentId is not Guid incident) return Results.NotFound();
            var parameters = new Dictionary<string, string>();
            foreach (var key in new[] { "site", "path", "sha256" })
            {
                if (!finding.Evidence.TryGetValue(key, out var value)) return Results.Conflict();
                parameters[key] = value;
            }
            return await RequestSiteFileActionAsync(db, http, finding.OrganizationId, finding.ServerId, incident,
                ActionKinds.QuarantineSiteFile, parameters, ct);
        }).RequireAuthorization();
        admin.MapPost("/guards/web/actions/{id:guid}/restore-file", async (Guid id, KellaDbContext db, HttpContext http,
            CancellationToken ct) =>
        {
            var original = await db.Actions.AsNoTracking().SingleOrDefaultAsync(a => a.Id == id &&
                a.Kind == ActionKinds.QuarantineSiteFile && a.Status == ActionStatus.Succeeded, ct);
            if (original?.IncidentId is not Guid incident) return Results.NotFound();
            return await RequestSiteFileActionAsync(db, http, original.OrganizationId, original.ServerId, incident,
                ActionKinds.RestoreSiteFile, new(original.Params) { ["revertsActionId"] = original.Id.ToString("D") }, ct);
        }).RequireAuthorization();
        admin.MapPost("/guards/mail/campaigns", async (MailCampaignInput input, KellaDbContext db,
            HttpContext http, CancellationToken ct) =>
        {
            var now = DateTimeOffset.UtcNow;
            if (input.SentAt < now.AddDays(-7) || input.SentAt > now)
                return Results.Problem("Enter a send time in the past seven days.", statusCode: 400);
            var mappings = await db.Assets.AsNoTracking().Where(a => a.WorkspaceId == input.WorkspaceId &&
                a.TenantId == input.TenantId && a.ServerId != null &&
                (a.Kind == AssetKind.Mailbox || a.Kind == AssetKind.Domain))
                .OrderBy(a => a.Id).Select(a => new { a.Id, a.ServerId, a.OrganizationId }).FirstOrDefaultAsync(ct);
            if (mappings is null) return Results.NotFound();
            var campaign = new KellaEvent
            {
                OrganizationId = mappings.OrganizationId, ServerId = mappings.ServerId!.Value, AssetId = mappings.Id,
                WorkspaceId = input.WorkspaceId, TenantId = input.TenantId, Ts = input.SentAt.ToUniversalTime(),
                Module = Modules.Mail, Type = EventTypes.MailCampaignConfirmed, Severity = Severity.Info,
            };
            db.Events.Add(campaign);
            TenantEndpoints.Audit(db, campaign.OrganizationId, http, "mail.campaign_confirmed", $"event:{campaign.Id}",
                System.Text.Json.JsonSerializer.Serialize(new { input.WorkspaceId, input.TenantId, input.SentAt }));
            await db.SaveChangesAsync(ct);
            return Results.Ok(new { campaign.Id });
        }).RequireAuthorization();
        admin.MapGet("/guards/web/sites/{id:guid}/waf/{mode}", async (Guid id, string mode, KellaDbContext db,
            IConfiguration config, CloudflareSiteWaf waf, CancellationToken ct) =>
        {
            var site = await db.Assets.AsNoTracking().SingleOrDefaultAsync(a => a.Id == id && a.Kind == AssetKind.Site, ct);
            if (site is null) return Results.NotFound();
            var target = CloudflareSiteWaf.ConfiguredTarget(config, site, mode);
            if (target is null) return Results.Ok(new { status = "unconfigured" });
            try
            {
                return Results.Ok(new { status = await waf.ReadAsync(target, site, ct) ? "enabled" : "disabled" });
            }
            catch (Exception ex) when (!ct.IsCancellationRequested &&
                ex is HttpRequestException or InvalidOperationException or System.Text.Json.JsonException or
                    KeyNotFoundException or OperationCanceledException)
            {
                return Results.Problem("Cloudflare rule configuration could not be verified.", statusCode: 502);
            }
        }).RequireAuthorization();
        admin.MapPut("/servers/{id:guid}/mail-sending-ip", async (Guid id, MailSendingIpInput input, KellaDbContext db,
            OrgContext org, HttpContext http, CancellationToken ct) =>
        {
            if (!await db.Servers.AnyAsync(s => s.Id == id, ct)) return Results.NotFound();
            var address = input.Address is null ? null : MailSendingAddress.Parse(input.Address);
            if (input.Address is not null && address is null)
                return Results.Problem("Enter one unicast SMTP sending IP address.", statusCode: 400);
            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            var key = MailSendingAddress.Key(id);
            if (organization.Settings.GetValueOrDefault(key) == address) return Results.NoContent();
            if (address is null) organization.Settings.Remove(key);
            else organization.Settings[key] = address;
            TenantEndpoints.Audit(db, organization.Id, http, "mail.sending_ip_updated", $"server:{id}",
                System.Text.Json.JsonSerializer.Serialize(new { address }));
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            return Results.NoContent();
        }).RequireAuthorization();
        admin.MapPut("/settings/alerts", async (AlertSettingsInput input, KellaDbContext db, OrgContext org, HttpContext http, CancellationToken ct) =>
        {
            var allowed = new[] { "dashboard", "telegram", "email", "whatsapp", "voice", "slack", "discord", "teams", "googlechat", "pagerduty", "opsgenie", "webhook" };
            if (input.Routes.Count != 4 || input.Routes.Select(r => r.Severity).Distinct(StringComparer.OrdinalIgnoreCase).Count() != 4 ||
                input.Routes.Any(r => !Enum.TryParse<Severity>(r.Severity, true, out var s) || !Enum.IsDefined(s) || r.Channels.Any(c => !allowed.Contains(c))))
                return Results.Problem("Provide each severity once and valid channels.", statusCode: 400);
            var rows = await db.AlertRoutes.ToListAsync(ct);
            foreach (var route in input.Routes)
            {
                var severity = Enum.Parse<Severity>(route.Severity, true);
                var row = rows.FirstOrDefault(r => r.Severity == severity);
                if (row is null) { row = new AlertRoute { OrganizationId = org.OrganizationId!.Value, Severity = severity }; db.AlertRoutes.Add(row); }
                row.Channels = route.Channels.Append("dashboard").Distinct().ToList();
                row.UpdatedAt = DateTimeOffset.UtcNow;
            }
            TenantEndpoints.Audit(db, org.OrganizationId!.Value, http, "alerts.updated", "alert_routes");
            await db.SaveChangesAsync(ct);
            return Results.NoContent();
        });
        admin.MapPost("/settings/alerts/test", (KellaDbContext db, HttpContext http, IEnumerable<IAlertChannel> channels, CancellationToken ct) =>
            NotificationSettingsEndpoints.TestAsync("telegram", db, http, channels, ct)).RequireRateLimiting("webhook");
    }

    private static async Task<IResult> RequestSiteFileActionAsync(KellaDbContext db, HttpContext http, Guid organization,
        Guid server, Guid incident, string kind, Dictionary<string, string> parameters, CancellationToken ct)
    {
        await using var transaction = await IpActionGate.LockServerAsync(db, server, ct);
        var existing = await db.Actions.AsNoTracking().Where(a => a.IncidentId == incident && a.Kind == kind &&
            (a.Status == ActionStatus.PendingApproval || a.Status == ActionStatus.Queued || a.Status == ActionStatus.Sent ||
            a.Status == ActionStatus.Succeeded)).Select(a => a.Params).ToListAsync(ct);
        if (existing.Any(row => row.Count == parameters.Count && parameters.All(p => row.GetValueOrDefault(p.Key) == p.Value)))
            return Results.Conflict();
        var action = new KellaAction
        {
            OrganizationId = organization, ServerId = server, IncidentId = incident, Kind = kind,
            Mode = ActionMode.Approval, Status = ActionStatus.PendingApproval, Params = parameters,
            RequestedBy = http.User.FindFirst("sub")?.Value ?? "system", ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30),
            Label = $"{(kind == ActionKinds.QuarantineSiteFile ? "Quarantine" : "Restore")} {parameters["path"]} on {parameters["site"]}"
        };
        if (!await ActionPreconditions.CanTargetAsync(db, action, ct)) return Results.Conflict();
        db.Actions.Add(action);
        TenantEndpoints.Audit(db, organization, http, "action.requested", $"action:{action.Id}");
        await db.SaveChangesAsync(ct);
        if (transaction is not null) await transaction.CommitAsync(ct);
        return Results.Ok(new { action.Id });
    }

    /// <summary>Hourly chart series per guard: failed and successful logins for mail and voice, all events for web.</summary>
    internal static IReadOnlyList<HourlySeriesDefinition> GuardHourlySeries(string module) => module switch
    {
        "mail" => [new("failed", "Failed logins", [EventTypes.MailAuthFailed]),
            new("succeeded", "Successful logins", [EventTypes.MailAuthSucceeded])],
        "voice" => [new("failed", "Failed SIP logins", [EventTypes.VoiceSipAuthFailed]),
            new("succeeded", "Successful SIP logins", [EventTypes.VoiceSipAuthSucceeded])],
        _ => [new("events", "Web events", null)],
    };
}
