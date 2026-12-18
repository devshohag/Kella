using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Kella.Core;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Rules;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Security;

using Kella.Infrastructure.Graph;

namespace Kella.Infrastructure.Pipeline;

/// <summary>
/// Consumes events, runs every rule interested in the event type, persists findings,
/// opens or joins incidents and queues actions (SPEC §9, §11).
/// TODO(Phase 1): move incident grouping + playbooks into a PlaybookRunner and load playbooks from YAML.
/// </summary>
public sealed class RuleEngineService(
    IEventBus bus,
    IEnumerable<IRule> rules,
    IServiceScopeFactory scopes,
    ILogger<RuleEngineService> log,
    GraphEventProjector graph) : BackgroundService
{
    private readonly IRule[] _rules = rules.ToArray();

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await RestoreWindowsAsync(ct);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await ConsumeAsync(ct);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogError(ex, "Event subscription interrupted. Retrying.");
            }
            if (!ct.IsCancellationRequested) await Task.Delay(TimeSpan.FromSeconds(2), ct);
        }
    }

    private async Task ConsumeAsync(CancellationToken ct)
    {
        await foreach (var delivery in bus.SubscribeAsync(ct))
        {
            var evt = delivery.Event;
            using var scope = scopes.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(evt.OrganizationId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var receipt = await db.EventReceipts.SingleOrDefaultAsync(r => r.Id == evt.Id, ct);
            if (receipt?.ProcessedAt != null || (receipt is null && await db.Events.AnyAsync(e => e.Id == evt.Id && e.Ts == evt.Ts, ct)))
            {
                await delivery.AcknowledgeAsync(ct);
                continue;
            }
            var organization = await db.Organizations.AsNoTracking().SingleOrDefaultAsync(o => o.Id == evt.OrganizationId, ct);
            var login = organization is { DisabledAt: null } && evt.Type == EventTypes.MailAuthSucceeded &&
                _rules.Any(rule => rule is MailNewCountryLoginRule)
                ? await ObserveMailLoginAsync(db, scope.ServiceProvider.GetRequiredService<IMailLoginCountrySource>(), evt, ct)
                : null;
            if (login is { } loginEvidence) evt.Attrs["country"] = loginEvidence.Country;
            RuleMatch? outboundSpike = null;
            // Maintenance window (Phase E): paused server opens no new incidents.
            var pausedServer = evt.ServerId != Guid.Empty && await db.Servers.AsNoTracking()
                .AnyAsync(s => s.Id == evt.ServerId && s.PausedUntil != null && s.PausedUntil > DateTimeOffset.UtcNow, ct);
            foreach (var rule in _rules.Where(r => r.EventTypes.Contains(evt.Type)))
            {
                if (organization is null || organization.DisabledAt.HasValue) break;
                var mode = RulePolicy.Resolve(organization.Settings, rule.Code, evt.WorkspaceId, evt.TenantId);
                if (mode == RulePolicy.Disabled && rule is not MailOutboundSpikeRule) continue;
                var match = rule switch
                {
                    MailNewCountryLoginRule countryRule when login is { } observed =>
                        countryRule.Evaluate(observed.Mailbox, observed.Country, observed.PriorCountries),
                    MailAccountTakeoverRule takeover when outboundSpike is not null =>
                        await CorrelateMailTakeoverAsync(db, evt, takeover, outboundSpike, ct),
                    MailQueueGrowthRule queue => queue.Evaluate(evt, await ReadPreviousMailQueueAsync(db, evt, ct)),
                    WebTrafficRule web when evt.AssetId.HasValue && WebTrafficSample.Read(evt) is not null =>
                        web.Evaluate(evt, await ReadWebHistoryAsync(db, evt, ct), await HasMailCampaignAsync(db, evt, ct)),
                    TollFraudRule toll => await EvaluateTollFraudAsync(db, evt, organization, toll, ct),
                    _ => Evaluate(rule, evt, organization)
                };
                if (match is null) continue;
                if (pausedServer && !match.IsRecovery) continue;
                if (rule is MailOutboundSpikeRule) outboundSpike = match;
                if (mode == RulePolicy.Disabled) continue;
                if (mode == RulePolicy.AlertOnly) match = match with { Actions = [] };
                else if (match.Actions.Count > 0)
                    match = match with { Actions = match.Actions.Where(action =>
                        RulePolicy.AllowsAction(organization.Settings, rule.Code, evt.WorkspaceId, evt.TenantId, action.Kind)).ToArray() };
                if (mode == RulePolicy.ApprovalRequired)
                    match = match with { Actions = match.Actions.Select(action => action with { Mode = ActionMode.Approval }).ToArray() };
                // Retain this match during transient database failures; evaluating again mutates rule windows.
                while (!ct.IsCancellationRequested)
                {
                    try { await PersistAsync(evt, match, ct, DeliveryFindingId(evt, match.RuleCode)); break; }
                    catch (Exception ex) when (!ct.IsCancellationRequested)
                    {
                        log.LogError(ex, "Persisting finding for {Rule} failed; retrying", rule.Code);
                        await Task.Delay(TimeSpan.FromSeconds(2), ct);
                    }
                }
            }
            if (receipt is null) db.Events.Add(evt);
            else
            {
                receipt.ProcessedAt = DateTimeOffset.UtcNow;
                if (login is not null)
                {
                    var stored = await db.Events.SingleOrDefaultAsync(row => row.Id == evt.Id && row.Ts == evt.Ts, ct);
                    if (stored is not null) stored.Attrs["country"] = login.Country;
                }
            }
            if (organization is not null) await graph.ProjectAsync(db, evt, organization, ct);
            while (true)
            {
                try { await db.SaveChangesAsync(ct); break; }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    log.LogError(ex, "Recording processed event {EventId} failed; retrying", evt.Id);
                    await Task.Delay(TimeSpan.FromSeconds(2), ct);
                    // Another worker may have created the same graph node or edge; read it again.
                    if (organization is not null && GraphEventProjector.DiscardPending(db))
                        await graph.ProjectAsync(db, evt, organization, ct);
                }
            }
            await delivery.AcknowledgeAsync(ct);
        }
    }

    private static async Task<RuleMatch?> EvaluateTollFraudAsync(KellaDbContext db, KellaEvent evt,
        Organization organization, TollFraudRule rule, CancellationToken ct)
    {
        if (evt.AssetId is not Guid asset || evt.Attrs.GetValueOrDefault("direction") != "outbound" ||
            !evt.Attrs.TryGetValue("trunk", out _) || evt.Attrs.GetValueOrDefault("destination") is not { } destination) return null;
        var prefix = $"voice.trunk:{asset:N}:";
        bool Matches(string key) => (organization.Settings.GetValueOrDefault(prefix + key) ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries)
            .Any(candidate => destination.StartsWith(candidate, StringComparison.Ordinal));
        if (Matches("allowed-prefixes")) return null;
        if (Matches("high-risk-prefixes")) return rule.Evaluate(evt, destination, 1, null, true);
        if (!organization.Settings.ContainsKey(prefix + "allowed-prefixes")) return null;

        var current = evt.Ts;
        var priorDaySlots = Enumerable.Range(1, 7).Select(day => current.AddDays(-day)).ToArray();
        var scoped = db.Events.AsNoTracking().Where(e => e.ServerId == evt.ServerId && e.AssetId == asset &&
            e.TenantId == evt.TenantId && e.WorkspaceId == evt.WorkspaceId && e.Type == EventTypes.VoiceCallStarted);
        async Task<int?> SlotCount(DateTimeOffset end)
        {
            var events = await scoped.Where(e => e.Ts > end.AddMinutes(-15) && e.Ts <= end && e.Id != evt.Id)
                .Select(e => e.Attrs).Take(2001).ToListAsync(ct);
            if (events.Count > 2000) return null;
            return events.Count(attrs => attrs.GetValueOrDefault("direction") == "outbound" &&
                attrs.GetValueOrDefault("destination") == destination);
        }
        var previous = new List<int>(7);
        foreach (var end in priorDaySlots)
        {
            var count = await SlotCount(end);
            if (count is > 0) previous.Add(count.Value);
        }
        if (previous.Count < 3 || await SlotCount(current) is not int recent) return null;
        return rule.Evaluate(evt, destination, recent + 1, previous.Max(), false);
    }


    public static async Task<IReadOnlyList<WebTrafficSample>> ReadWebHistoryAsync(
        KellaDbContext db, KellaEvent evt, CancellationToken ct)
    {
        var hour = evt.Ts.UtcDateTime.Date.AddHours(evt.Ts.UtcDateTime.Hour);
        var hourlyQueries = Enumerable.Range(1, 7).Select(day =>
        {
            var start = new DateTimeOffset(hour.AddDays(-day), TimeSpan.Zero);
            var end = start.AddHours(1);
            return db.Events.AsNoTracking().Where(e => e.Type == EventTypes.WebRequestSummary &&
                    e.ServerId == evt.ServerId && e.AssetId == evt.AssetId && e.TenantId == evt.TenantId &&
                    e.WorkspaceId == evt.WorkspaceId && e.Ts >= start && e.Ts < end)
                .OrderBy(e => e.Ts).ThenBy(e => e.Id).Take(60);
        });
        var samples = await hourlyQueries.Aggregate((left, right) => left.Concat(right)).ToListAsync(ct);
        return samples.Select(WebTrafficSample.Read).OfType<WebTrafficSample>().ToArray();
    }

    private static Task<bool> HasMailCampaignAsync(KellaDbContext db, KellaEvent evt, CancellationToken ct) =>
        evt.TenantId is null || evt.WorkspaceId is null ? Task.FromResult(false) :
        db.Events.AnyAsync(e => e.Type == EventTypes.MailCampaignConfirmed &&
            e.TenantId == evt.TenantId && e.WorkspaceId == evt.WorkspaceId &&
            e.Ts >= evt.Ts.AddHours(-1) && e.Ts <= evt.Ts, ct);

    private static async Task<int?> ReadPreviousMailQueueAsync(KellaDbContext db, KellaEvent evt, CancellationToken ct)
    {
        var earliest = evt.Ts.AddMinutes(-65);
        var latest = evt.Ts.AddMinutes(-55);
        var samples = await db.Events.AsNoTracking().Where(e => e.ServerId == evt.ServerId &&
            e.WorkspaceId == evt.WorkspaceId && e.TenantId == evt.TenantId &&
            e.Type == EventTypes.MailQueueSize && e.Ts >= earliest && e.Ts <= latest)
            .OrderByDescending(e => e.Ts).Take(60).ToListAsync(ct);
        return samples.OrderBy(e => Math.Abs((e.Ts - evt.Ts.AddHours(-1)).Ticks))
            .Select(MailQueueGrowthRule.Count).FirstOrDefault(count => count.HasValue);
    }

    private static async Task<RuleMatch?> CorrelateMailTakeoverAsync(KellaDbContext db, KellaEvent evt,
        MailAccountTakeoverRule rule, RuleMatch spike, CancellationToken ct)
    {
        var mailbox = spike.Evidence["sender"];
        var cutoff = evt.Ts.AddHours(-2);
        var candidates = db.Findings.AsNoTracking().Where(f => f.ServerId == evt.ServerId &&
            f.WorkspaceId == evt.WorkspaceId && f.TenantId == evt.TenantId &&
            f.LastSeen >= cutoff && f.LastSeen < evt.Ts &&
            (f.RuleCode == MailBruteForceAccountRule.RuleCode || f.RuleCode == MailNewCountryLoginRule.RuleCode))
            .OrderByDescending(f => f.LastSeen).AsAsyncEnumerable();
        await foreach (var finding in candidates.WithCancellation(ct))
        {
            if (string.Equals(finding.Evidence.GetValueOrDefault("mailbox"), mailbox, StringComparison.OrdinalIgnoreCase))
                return rule.Evaluate(mailbox, finding.RuleCode, finding.LastSeen, spike);
        }
        return null;
    }

    private static async Task<MailLogin?> ObserveMailLoginAsync(KellaDbContext db, IMailLoginCountrySource source,
        KellaEvent evt, CancellationToken ct)
    {
        var mailbox = MailboxLoginIdentity.Read(evt);
        var country = MailLoginCountrySource.NormalizeCode(evt.Attrs.GetValueOrDefault("country"));
        if (country is null && System.Net.IPAddress.TryParse(evt.SourceIp, out var ip)) country = source.FindCountry(ip);
        if (mailbox is null || country is null) return null;

        var identityScope = MailboxLoginIdentity.Scope(evt);
        var known = await db.MailboxCountries.Where(row => row.ServerId == evt.ServerId && row.Scope == identityScope &&
            row.Mailbox == mailbox).ToListAsync(ct);
        if (known.Any(row => row.LastSeenAt > evt.Ts)) return null;
        var cutoff = evt.Ts.AddDays(-90);
        var prior = known.Where(row => row.LastSeenAt >= cutoff).Select(row => row.Country).ToArray();
        var current = known.SingleOrDefault(row => row.Country == country);
        if (current is null)
        {
            db.MailboxCountries.Add(new MailboxCountry
            {
                OrganizationId = evt.OrganizationId, ServerId = evt.ServerId,
                Scope = identityScope, Mailbox = mailbox, Country = country, LastSeenAt = evt.Ts
            });
        }
        else if (evt.Ts > current.LastSeenAt) current.LastSeenAt = evt.Ts;
        db.MailboxCountries.RemoveRange(known.Where(row => row != current && row.LastSeenAt < cutoff));
        return new MailLogin(mailbox, country, prior);
    }

    private sealed record MailLogin(string Mailbox, string Country, string[] PriorCountries);

    private async Task RestoreWindowsAsync(CancellationToken ct)
    {
        using var discovery = scopes.CreateScope();
        var baselineProvider = discovery.ServiceProvider.GetRequiredService<IBaselineProvider>();
        var organizations = await discovery.ServiceProvider.GetRequiredService<KellaDbContext>().Organizations
            .AsNoTracking().Where(o => o.DisabledAt == null).ToListAsync(ct);
        var cutoff = DateTimeOffset.UtcNow.AddHours(-2);
        var eventTypes = _rules.SelectMany(r => r.EventTypes).Distinct().ToArray();
        foreach (var organization in organizations)
        {
            var organizationId = organization.Id;
            baselineProvider.PopulateFromDatabase(organizationId);
            using var scope = scopes.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organizationId);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var recent = await (from receipt in db.EventReceipts
                join evt in db.Events on new { receipt.Id, Ts = receipt.EventTs } equals new { evt.Id, evt.Ts }
                where receipt.ProcessedAt != null && evt.Ts >= cutoff && eventTypes.Contains(evt.Type)
                orderby receipt.ProcessedAt descending, evt.Id descending
                select evt).Take(50_000).AsNoTracking().ToListAsync(ct);
            recent.Reverse();
            foreach (var evt in recent)
                foreach (var rule in _rules.Where(r => r.EventTypes.Contains(evt.Type) &&
                    (r is MailOutboundSpikeRule ||
                     RulePolicy.Resolve(organization.Settings, r.Code, evt.WorkspaceId, evt.TenantId) != RulePolicy.Disabled)))
                    Evaluate(rule, evt, organization); // Rebuild window state without emitting findings or actions.
        }
    }

    private static RuleMatch? Evaluate(IRule rule, KellaEvent evt, Organization organization)
    {
        if (rule is SipBruteForceRule or WindowsRdpRule && System.Net.IPAddress.TryParse(evt.SourceIp, out var source)
            && OrganizationIpAllowlist.Contains(OrganizationIpAllowlist.Read(organization.Settings), source)) return null;
        return rule is SshBruteForceRule ssh
            ? ssh.Evaluate(evt, RulePolicy.SshParameters(organization.Settings)) : rule.Evaluate(evt);
    }

    public Task PersistMatchAsync(KellaEvent evt, RuleMatch match, CancellationToken ct = default) =>
        PersistAsync(evt, match, ct);

    private static Guid DeliveryFindingId(KellaEvent evt, string ruleCode)
    {
        var identity = System.Text.Encoding.UTF8.GetBytes($"{evt.OrganizationId:N}:{evt.Id:N}:{ruleCode}");
        return new Guid(System.Security.Cryptography.SHA256.HashData(identity).AsSpan(0, 16));
    }

    private async Task PersistAsync(KellaEvent evt, RuleMatch match, CancellationToken ct, Guid? deliveryFindingId = null)
    {
        using var scope = scopes.CreateScope();
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(evt.OrganizationId);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        if (!await db.IsOrganizationActiveAsync(evt.OrganizationId, ct)) return;
        if (deliveryFindingId is Guid findingId && await db.Findings.AnyAsync(f => f.Id == findingId, ct))
            return;
        var signer = scope.ServiceProvider.GetRequiredService<CommandSigner>();
        var router = scope.ServiceProvider.GetRequiredService<IAlertRouter>();
        await using var ipTransaction = await IpActionGate.LockServerAsync(db, evt.ServerId, ct);
        if (deliveryFindingId is Guid lockedFindingId && ipTransaction is not null &&
            await db.Findings.AnyAsync(f => f.Id == lockedFindingId, ct)) return;

        match = await ApplyOwnIpSafetyAsync(db, evt, match, ct);

        var twoHoursAgo = evt.Ts.AddHours(-2);
        var family = match.RuleCode.Contains('.') ? match.RuleCode.Split('.')[0] : match.RuleCode;
        var incidentKey = match.IncidentKey ?? (HostUsageRule.IsHostUsage(match.RuleCode) ? match.RuleCode : null);
        if (match.IsRecovery)
        {
            if (incidentKey is not null) await ResolveIncidentAsync(db, evt, match, incidentKey, ct);
            return;
        }
        if (incidentKey is not null) family = incidentKey;

        // Organization-level findings (cloud resources without an agent) use an empty server ID.
        Guid? incidentServer = evt.ServerId == Guid.Empty ? null : evt.ServerId;
        var scopedIncidents = db.Incidents
            .Where(i => i.ServerId == incidentServer &&
                        i.TenantId == evt.TenantId &&
                        i.WorkspaceId == evt.WorkspaceId);
        Incident? incident = null;
        if (incidentKey is not null)
        {
            if (await scopedIncidents.AnyAsync(i => i.Type == incidentKey &&
                i.Status == IncidentStatus.Resolved && i.ResolvedAt >= evt.Ts, ct)) return;
            incident = await scopedIncidents.Where(i => i.Type == incidentKey && i.Status != IncidentStatus.Resolved)
                .OrderByDescending(i => i.OpenedAt).FirstOrDefaultAsync(ct);
        }
        else
        {
            var openIncidents = await scopedIncidents.Where(i => i.Status != IncidentStatus.Resolved &&
                i.OpenedAt >= twoHoursAgo).OrderByDescending(i => i.OpenedAt).ToListAsync(ct);
            incident = openIncidents.FirstOrDefault(i => i.Subtype != "server.down" && !HostUsageRule.IsHostUsage(i.Type) &&
                !i.Type.StartsWith(EventTypes.ServiceDown + ":", StringComparison.Ordinal) &&
                (i.Type == family || i.Type.StartsWith(family + ".")));
        }

        var isNewIncident = false;
        var severityIncreased = false;
        var newApprovalActionAdded = false;

        if (incident is null)
        {
            isNewIncident = true;
            incident = new Incident
            {
                OrganizationId = evt.OrganizationId,
                Number = await IncidentNumberAllocator.AllocateNextNumberAsync(db, evt.OrganizationId, ct),
                TenantId = evt.TenantId,
                WorkspaceId = evt.WorkspaceId,
                ServerId = incidentServer,
                Type = family,
                Subtype = match.RuleCode,
                Severity = match.Severity,
                Title = match.Title,
                Summary = match.Summary,
                OpenedAt = evt.Ts,
            };
            db.Incidents.Add(incident);
        }
        else
        {
            // Join existing incident
            if (match.Severity > incident.Severity)
            {
                incident.Severity = match.Severity;
                severityIncreased = true;
            }
            incident.Summary = $"{incident.Summary}\n{match.Summary}".Trim();
            incident.UpdatedAt = DateTimeOffset.UtcNow;
        }

        db.Findings.Add(new Finding
        {
            Id = deliveryFindingId ?? Guid.CreateVersion7(),
            OrganizationId = evt.OrganizationId,
            RuleCode = match.RuleCode,
            TenantId = evt.TenantId,
            WorkspaceId = evt.WorkspaceId,
            ServerId = evt.ServerId,
            Severity = match.Severity,
            Title = match.Title,
            Summary = match.Summary,
            Evidence = new(match.Evidence),
            FirstSeen = evt.Ts,
            LastSeen = evt.Ts,
            IncidentId = incident.Id,
        });

        // Expire any queued actions older than their command's expiry (10 minutes)
        var now = DateTimeOffset.UtcNow;
        var staleQueuedThreshold = now.AddMinutes(-10);
        var staleQueuedActions = await db.Actions
            .Where(a => a.ServerId == evt.ServerId && a.Status == ActionStatus.Queued && a.CreatedAt <= staleQueuedThreshold &&
                a.Kind != ActionKinds.EnableSiteWaf && a.Kind != ActionKinds.DisableSiteWaf)
            .ToListAsync(ct);
        foreach (var sq in staleQueuedActions)
        {
            sq.Status = ActionStatus.Expired;
        }

        // Query active auto actions on this server to deduplicate auto actions
        var candidateServerActions = await db.Actions
            .Where(a => a.ServerId == evt.ServerId &&
                        (a.Status == ActionStatus.Queued || a.Status == ActionStatus.Sent || a.Status == ActionStatus.Succeeded))
            .ToListAsync(ct);

        var activeServerActions = candidateServerActions.Where(a => IsAutoActionActive(a, now)).ToList();

        var existingIncidentActions = await db.Actions
            .Where(a => a.IncidentId == incident.Id && a.Status != ActionStatus.Rejected && a.Status != ActionStatus.Failed)
            .ToListAsync(ct);

        var policy = match.Actions.Count == 0 ? null :
            await db.Organizations.AsNoTracking().SingleOrDefaultAsync(o => o.Id == evt.OrganizationId, ct);
        var paused = policy is not null && ActionPause.IsPaused(policy);
        var allowlist = policy is null ? [] : OrganizationIpAllowlist.Read(policy.Settings);
        var targetServer = match.Actions.Count == 0 ? null :
            await db.Servers.AsNoTracking().SingleOrDefaultAsync(s => s.Id == evt.ServerId, ct);
        foreach (var suggestion in match.Actions)
        {
            var s = ActionRisk.Classify(suggestion.Kind) is ActionRiskTier.Disruptive or ActionRiskTier.Destructive
                ? suggestion with { Mode = ActionMode.Approval } : suggestion;
            if (targetServer is null || targetServer.Status == ServerStatus.Disabled ||
                !ActionPreconditions.Allows(s.Kind, s.Params, targetServer.PublicIp, allowlist)) continue;
            if (match.RuleCode == WindowsRdpRule.RuleCode &&
                (targetServer.Capabilities.GetValueOrDefault("platform.windows") != "available" ||
                 targetServer.Capabilities.GetValueOrDefault("executor.windows_rdp_firewall") != "available")) continue;
            if (s.Kind == ActionKinds.CapSiteCpu && (policy?.Settings.GetValueOrDefault(
                RulePolicy.PlaybookKey(match.RuleCode, null))?.Split(',').Contains(ActionKinds.CapSiteCpu) != true ||
                !await ActionPreconditions.HasSiteCpuTargetAsync(db, evt.ServerId,
                    evt.WorkspaceId, evt.TenantId, s.Params["site"], ct))) continue;
            if (s.Kind == ActionKinds.BlockIp && s.Params.TryGetValue("ip", out var targetIp) &&
                await IpActionGate.HasPendingUnblockAsync(db, evt.ServerId, targetIp, ct)) continue;
            if (paused && !ActionPause.IsRecovery(s.Kind)) continue;
            if (s.Mode == ActionMode.Auto)
            {
                var duplicateAuto = activeServerActions.Any(ea =>
                    ea.Kind == s.Kind &&
                    (ParamsEqual(ea.Params, s.Params) ||
                     (s.Kind == ActionKinds.BlockIp &&
                      ea.Params.GetValueOrDefault("ip") == s.Params.GetValueOrDefault("ip"))));
                if (duplicateAuto) continue;
            }
            else
            {
                var duplicatePending = existingIncidentActions.Concat(activeServerActions).Any(ea =>
                    ea.Kind == s.Kind &&
                    ea.Status is not (ActionStatus.Expired or ActionStatus.Reverted) &&
                    (ea.Status != ActionStatus.Succeeded || ea.Params.GetValueOrDefault("scope") != "windows-rdp" ||
                     (ea.ExecutedAt ?? ea.CreatedAt).AddMinutes(15) > now) &&
                    ParamsEqual(ea.Params, s.Params));
                if (duplicatePending) continue;
            }

            DateTimeOffset? expiresAt = null;
            if (s.Mode == ActionMode.Approval)
            {
                expiresAt = DateTimeOffset.UtcNow.AddHours(24);
            }
            else if (s.Mode == ActionMode.Auto)
            {
                if (s.Params.TryGetValue("ttlSec", out var ttlStr) && int.TryParse(ttlStr, out var ttlSec))
                {
                    expiresAt = DateTimeOffset.UtcNow.AddSeconds(ttlSec);
                }
                else
                {
                    expiresAt = DateTimeOffset.UtcNow.AddHours(1);
                }
            }

            var action = new KellaAction
            {
                OrganizationId = evt.OrganizationId,
                IncidentId = incident.Id,
                ServerId = evt.ServerId,
                Kind = s.Kind,
                Params = new(s.Params),
                Mode = s.Mode,
                Label = s.Label,
                Status = s.Mode == ActionMode.Auto ? ActionStatus.Queued : ActionStatus.PendingApproval,
                ExpiresAt = expiresAt,
            };
            db.Actions.Add(action);
            activeServerActions.Add(action);
            existingIncidentActions.Add(action);

            if (s.Mode == ActionMode.Approval)
            {
                newApprovalActionAdded = true;
            }
            else if (s.Mode == ActionMode.Auto)
            {
                db.AgentCommands.Add(AgentCommands.Queue(
                    signer,
                    evt.ServerId,
                    action.Id,
                    s.Kind,
                    s.Params,
                    DateTimeOffset.UtcNow.AddMinutes(10)));
            }
        }

        if (isNewIncident)
        {
            db.AuditLog.Add(new AuditEntry
            {
                OrganizationId = evt.OrganizationId,
                ActorType = "system",
                ActorId = match.RuleCode,
                Verb = "incident.opened",
                Target = $"incident:{incident.Id}",
            });
        }

        await db.SaveChangesAsync(ct);
        if (ipTransaction is not null) await ipTransaction.CommitAsync(ct);
        log.LogInformation("INC-{Number} processed for rule {Rule}: {Title}", incident.Number, match.RuleCode, match.Title);

        if (isNewIncident || severityIncreased || newApprovalActionAdded)
        {
            try { await router.RouteAsync(incident, ct); }
            catch (Exception ex) { log.LogError(ex, "Routing alerts for INC-{Number} failed", incident.Number); }
        }
    }


    private static async Task<RuleMatch> ApplyOwnIpSafetyAsync(
        KellaDbContext db, KellaEvent evt, RuleMatch match, CancellationToken ct)
    {
        var blocks = match.Actions.Where(a => a.Kind == ActionKinds.BlockIp &&
            a.Params.TryGetValue("ip", out var ip) && System.Net.IPAddress.TryParse(ip, out _)).ToArray();
        if (blocks.Length == 0 || evt.ServerId == Guid.Empty) return match;

        var actions = new List<SuggestedAction>();
        var evidence = new Dictionary<string, string>(match.Evidence);
        var notes = new List<string>();
        foreach (var action in match.Actions)
        {
            if (action.Kind != ActionKinds.BlockIp ||
                !action.Params.TryGetValue("ip", out var rawIp) ||
                !System.Net.IPAddress.TryParse(rawIp, out var target))
            {
                actions.Add(action);
                continue;
            }
            var normalized = target.IsIPv4MappedToIPv6 ? target.MapToIPv4() : target;
            var variants = new[] { rawIp, normalized.ToString(), normalized.MapToIPv6().ToString() }
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            var cutoff = evt.Ts.AddDays(-30);
            var lastSuccess = await db.Events.AsNoTracking()
                .Where(e => e.ServerId == evt.ServerId && e.Type == EventTypes.SshAuthSucceeded &&
                    e.SourceIp != null && variants.Contains(e.SourceIp) && e.Ts >= cutoff && e.Ts <= evt.Ts.AddMinutes(5))
                .OrderByDescending(e => e.Ts).Select(e => (DateTimeOffset?)e.Ts).FirstOrDefaultAsync(ct);
            if (lastSuccess is DateTimeOffset trustedAt)
            {
                evidence["autoBlockSuppressed"] = "trusted-ssh-login";
                evidence["lastSuccessfulSshLogin"] = trustedAt.ToString("O");
                notes.Add($"Not auto-blocked: {normalized} had a successful SSH login on this server " +
                    $"within the last 30 days ({trustedAt:u}), so Kella treats it as a possible owner/admin address. " +
                    "This is alert-only; review the account and add the address to the allowlist if it is yours.");
                continue;
            }

            var baseTtl = action.Params.TryGetValue("ttlSec", out var rawTtl) &&
                int.TryParse(rawTtl, out var parsedTtl) && parsedTtl > 0 ? parsedTtl : 86_400;
            var repeatCutoff = DateTimeOffset.UtcNow.AddDays(-7);
            var prior = await db.Actions.AsNoTracking()
                .Where(a => a.ServerId == evt.ServerId && a.Kind == ActionKinds.BlockIp &&
                    a.CreatedAt >= repeatCutoff &&
                    (a.Status == ActionStatus.Succeeded || a.Status == ActionStatus.Sent || a.Status == ActionStatus.Queued))
                .Select(a => a.Params).ToListAsync(ct);
            var priorCount = prior.Count(p => p.GetValueOrDefault("ip") == rawIp ||
                p.GetValueOrDefault("ip") == normalized.ToString());
            if (priorCount == 0 || action.Params.ContainsKey("scope"))
            {
                actions.Add(action);
                continue;
            }
            var multiplier = priorCount == 1 ? 3 : 7;
            var ttl = Math.Min(7 * 86_400, checked(baseTtl * multiplier));
            var parameters = new Dictionary<string, string>(action.Params) { ["ttlSec"] = ttl.ToString() };
            evidence["repeatOffenderBlocks7d"] = priorCount.ToString();
            evidence["blockTtlSeconds"] = ttl.ToString();
            actions.Add(action with
            {
                Params = parameters,
                Label = $"Block {normalized} for {TimeSpan.FromSeconds(ttl).TotalHours:0.##} hours (repeat offender)",
            });
        }
        return match with
        {
            Actions = actions,
            Evidence = evidence,
            Summary = notes.Count == 0 ? match.Summary : $"{match.Summary}\n{string.Join("\n", notes)}",
        };
    }

    private static async Task ResolveIncidentAsync(KellaDbContext db, KellaEvent evt, RuleMatch match, string incidentKey, CancellationToken ct)
    {
        var incidents = await db.Incidents.Where(i => i.ServerId == evt.ServerId && i.WorkspaceId == evt.WorkspaceId &&
            i.TenantId == evt.TenantId && i.Type == incidentKey && i.Status != IncidentStatus.Resolved &&
            i.OpenedAt <= evt.Ts).ToListAsync(ct);
        if (incidents.Count == 0) return;
        foreach (var incident in incidents)
        {
            incident.Status = IncidentStatus.Resolved;
            incident.ResolvedAt = evt.Ts;
            incident.Summary = $"{incident.Summary}\n{match.Summary}".Trim();
            incident.UpdatedAt = DateTimeOffset.UtcNow;
            db.AuditLog.Add(new AuditEntry
            {
                OrganizationId = evt.OrganizationId,
                ActorType = "system", ActorId = match.RuleCode,
                Verb = "incident.resolved", Target = $"incident:{incident.Id}",
            });
        }
        await db.SaveChangesAsync(ct);
    }

    private static bool ParamsEqual(IReadOnlyDictionary<string, string> a, IReadOnlyDictionary<string, string> b)
    {
        if (a.Count != b.Count) return false;
        foreach (var (k, v) in a)
        {
            if (!b.TryGetValue(k, out var bv) || bv != v) return false;
        }
        return true;
    }

    private static bool IsAutoActionActive(KellaAction a, DateTimeOffset now)
    {
        if (a.Status != ActionStatus.Queued && a.Status != ActionStatus.Sent && a.Status != ActionStatus.Succeeded)
            return false;

        if (a.Params.TryGetValue("ttlSec", out var ttlStr) && int.TryParse(ttlStr, out var ttlSec))
        {
            return a.CreatedAt.AddSeconds(ttlSec) > now;
        }

        if (a.ExpiresAt.HasValue && a.Kind != ActionKinds.BlockIp)
        {
            return a.ExpiresAt.Value > now;
        }

        return a.CreatedAt.AddHours(1) > now;
    }
}
