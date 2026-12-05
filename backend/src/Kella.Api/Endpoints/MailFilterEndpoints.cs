using System.Globalization;
using System.Text;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public sealed record MailFilterPolicyInput(string ExpectedVersion, double SpamThreshold, double RejectThreshold);

public static class MailFilterEndpoints
{
    public static void MapMailFilterEndpoints(this WebApplication app)
    {
        var read = app.MapGroup("/api/mail-security").RequireAuthorization().AddEndpointFilter<RequireOrgFilter>();
        read.MapGet("", ReadAsync).WithMetadata(new ScopedDashboardRead());
        read.MapGet("/messages/{id:guid}", DetailAsync).WithMetadata(new ScopedDashboardRead());
        read.MapGet("/report.csv", ExportAsync).WithMetadata(new ScopedDashboardRead());
        var admin = read.MapGroup("").AddEndpointFilter<AdminFilter>();
        admin.MapPost("/messages/{id:guid}/release", ReleaseAsync);
        admin.MapPost("/filters/{id:guid}/policy", PolicyAsync);
    }

    private static IQueryable<KellaEvent> Scoped(KellaDbContext db, HttpContext http, Guid? tenantId)
    {
        var scope = DashboardScope.From(http);
        return db.Events.AsNoTracking().Where(e => e.Module == "mail" &&
            (!scope.WorkspaceId.HasValue || e.WorkspaceId == scope.WorkspaceId) &&
            (!scope.TenantId.HasValue || e.TenantId == scope.TenantId) &&
            (!tenantId.HasValue || e.TenantId == tenantId));
    }

    private static bool Range(DateTimeOffset? from, DateTimeOffset? to, out DateTimeOffset start, out DateTimeOffset end)
    {
        end = to ?? DateTimeOffset.UtcNow;
        start = from ?? end.AddDays(-1);
        return start < end && end - start <= TimeSpan.FromDays(30) && end <= DateTimeOffset.UtcNow.AddMinutes(1);
    }

    private static async Task<IResult> ReadAsync(KellaDbContext db, HttpContext http, Guid? tenantId, Guid? serverId,
        DateTimeOffset? from, DateTimeOffset? to, int? offset, string? decision, bool? held, CancellationToken ct)
    {
        if (!Range(from, to, out var start, out var end)) return Results.BadRequest(new { title = "Select up to 30 days." });
        if (offset is < 0 or > 10000 || decision is not (null or "" or "delivered" or "spam" or "quarantined" or "rejected"))
            return Results.BadRequest();
        var query = Scoped(db, http, tenantId).Where(e => e.Ts >= start && e.Ts < end &&
            e.Type == EventTypes.MailFilterVerdict && (!serverId.HasValue || e.ServerId == serverId));
        var rows = await query.OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id).Take(10001).ToListAsync(ct);
        var observations = rows.Take(10000).GroupBy(MailFilterObservations.MessageKey)
            .Select(MailFilterObservations.Newest).Select(o => o with
            { Ambiguous = o.Ambiguous || rows.Count > 10000 && o.Event.Ts == rows[9999].Ts }).ToList();
        var latest = observations.Select(o => o.Event).ToList();
        var matched = observations.Where(o => (string.IsNullOrEmpty(decision) ||
            !o.Ambiguous && o.Event.Attrs.GetValueOrDefault("verdict") == decision) &&
            (held != true || o.Ambiguous || o.Event.Attrs.GetValueOrDefault("state") == "held")).ToList();
        var access = DashboardScope.From(http);
        var health = access.Restricted ? [] : await db.Events.AsNoTracking().Where(e =>
            e.Type == EventTypes.MailFilterHealth && e.Ts >= DateTimeOffset.UtcNow.AddDays(-1) &&
            e.Ts <= DateTimeOffset.UtcNow && (!serverId.HasValue || e.ServerId == serverId))
            .OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id).Take(1000).ToListAsync(ct);
        var filters = health.GroupBy(e => (e.ServerId, e.Attrs.GetValueOrDefault("adapter")))
            .Select(MailFilterObservations.Newest).Select(o => View(o.Event, o.Ambiguous ||
                health.Count == 1000 && o.Event.Ts == health[^1].Ts, o.Event.Ts < DateTimeOffset.UtcNow.AddMinutes(-5)));
        var allActions = await db.Actions.AsNoTracking().Where(a => a.Kind == ActionKinds.ReleaseFilterMessage ||
            a.Kind == ActionKinds.UpdateFilterPolicy).OrderByDescending(a => a.CreatedAt).Take(1000).ToListAsync(ct);
        var visible = await VisibleReleaseActionsAsync(db, http, tenantId, latest, allActions, ct);
        var actions = allActions.Where(a => !access.Restricted && !tenantId.HasValue || visible.Contains(a.Id))
            .Where(a => !serverId.HasValue || a.ServerId == serverId);
        return Results.Ok(new
        {
            from = start, to = end, truncated = rows.Count > 10000,
            messages = matched.Skip(offset ?? 0).Take(100).Select(o => View(o.Event, o.Ambiguous)),
            hasMore = matched.Count > (offset ?? 0) + 100,
            totals = observations.GroupBy(o => o.Ambiguous ? "unresolved" : o.Event.Attrs.GetValueOrDefault("verdict"))
                .ToDictionary(g => g.Key ?? "unknown", g => g.Count()),
            categories = observations.GroupBy(o => o.Ambiguous ? "unresolved" : o.Event.Attrs.GetValueOrDefault("category"))
                .ToDictionary(g => g.Key ?? "unknown", g => g.Count()),
            hourly = latest.GroupBy(e => new DateTimeOffset(e.Ts.UtcDateTime.Date.AddHours(e.Ts.UtcDateTime.Hour), TimeSpan.Zero))
                .OrderBy(g => g.Key).Select(g => new { at = g.Key, count = g.Count() }),
            filters, actions = actions.Take(100),
            customers = await db.Tenants.AsNoTracking().Where(t => (!access.TenantId.HasValue || t.Id == access.TenantId) &&
                (!access.WorkspaceId.HasValue || db.Assets.Any(a => a.TenantId == t.Id && a.WorkspaceId == access.WorkspaceId)))
                .Select(t => new { t.Id, t.Name }).ToListAsync(ct),
        });
    }

    private static async Task<IResult> DetailAsync(Guid id, KellaDbContext db, HttpContext http, CancellationToken ct)
    {
        var message = await Scoped(db, http, null).FirstOrDefaultAsync(e => e.Id == id && e.Type == EventTypes.MailFilterVerdict, ct);
        if (message is null) return Results.NotFound();
        var actions = await db.Actions.AsNoTracking().Where(a => a.ServerId == message.ServerId &&
            a.Kind == ActionKinds.ReleaseFilterMessage).OrderByDescending(a => a.CreatedAt).Take(1000).ToListAsync(ct);
        var visible = await VisibleReleaseActionsAsync(db, http, null, [message], actions, ct);
        var peers = await Scoped(db, http, null).Where(e => e.ServerId == message.ServerId && e.Ts == message.Ts &&
            e.Type == EventTypes.MailFilterVerdict).Take(10001).ToListAsync(ct);
        var matching = peers.Where(e => MailFilterObservations.MessageKey(e) == MailFilterObservations.MessageKey(message)).ToList();
        var ambiguous = peers.Count > 10000 || matching.Count > 0 && MailFilterObservations.Newest(matching).Ambiguous;
        return Results.Ok(new { message = View(message, ambiguous), actions = actions.Where(a => visible.Contains(a.Id)) });
    }

    private static object View(KellaEvent e, bool ambiguous, bool? stale = null) => new
    {
        e.Id, e.OrganizationId, e.ServerId, e.TenantId, e.WorkspaceId, e.AssetId, e.Ts,
        e.Module, e.Type, e.Severity, e.SourceIp, e.Attrs, ambiguous, stale,
    };

    private static async Task<HashSet<Guid>> VisibleReleaseActionsAsync(KellaDbContext db, HttpContext http, Guid? tenant,
        IReadOnlyCollection<KellaEvent> messages, IReadOnlyCollection<KellaAction> actions, CancellationToken ct)
    {
        var ids = actions.Where(a => a.Kind == ActionKinds.ReleaseFilterMessage)
            .Select(a => Guid.TryParse(a.Params.GetValueOrDefault("evidenceId"), out var id) ? id : Guid.Empty).ToArray();
        var evidence = await Scoped(db, http, tenant).Where(e => ids.Contains(e.Id) && e.Type == EventTypes.MailFilterVerdict).ToListAsync(ct);
        var keys = messages.Select(MailFilterObservations.MessageKey).ToHashSet();
        var allowed = evidence.Where(e => keys.Contains(MailFilterObservations.MessageKey(e))).ToDictionary(e => e.Id);
        return actions.Where(a => a.Kind == ActionKinds.ReleaseFilterMessage &&
            Guid.TryParse(a.Params.GetValueOrDefault("evidenceId"), out var id) && allowed.TryGetValue(id, out var e) &&
            a.ServerId == e.ServerId && a.Params.GetValueOrDefault("adapter") == e.Attrs.GetValueOrDefault("adapter") &&
            a.Params.GetValueOrDefault("messageId") == e.Attrs.GetValueOrDefault("messageId") &&
            a.Params.GetValueOrDefault("recipient") == e.Attrs.GetValueOrDefault("recipient")).Select(a => a.Id).ToHashSet();
    }

    private static async Task<IResult> ExportAsync(KellaDbContext db, HttpContext http, Guid? tenantId, Guid? serverId,
        DateTimeOffset? from, DateTimeOffset? to, CancellationToken ct)
    {
        if (!Range(from, to, out var start, out var end)) return Results.BadRequest();
        var rows = await Scoped(db, http, tenantId).Where(e => e.Type == EventTypes.MailFilterVerdict &&
            e.Ts >= start && e.Ts < end && (!serverId.HasValue || e.ServerId == serverId))
            .OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id).Take(10001).ToListAsync(ct);
        if (rows.Count > 10000) return Results.Problem("Export limit reached. Select a shorter range.", statusCode: 422);
        static string Cell(string value) => "\"" + (value.TrimStart().StartsWith('=') || value.TrimStart().StartsWith('+') ||
            value.TrimStart().StartsWith('-') || value.TrimStart().StartsWith('@') ? "'" : "") + value.Replace("\"", "\"\"") + "\"";
        var csv = new StringBuilder("Event,Time,Server,Customer,Recipient,Verdict,Category,Score,State\r\n");
        foreach (var e in rows)
            csv.AppendLine(string.Join(',', new[] { e.Id.ToString(), e.Ts.ToString("O"), e.ServerId.ToString(),
                e.TenantId?.ToString() ?? "", e.Attrs.GetValueOrDefault("recipient") ?? "", e.Attrs.GetValueOrDefault("verdict") ?? "",
                e.Attrs.GetValueOrDefault("category") ?? "", e.Attrs.GetValueOrDefault("score") ?? "", e.Attrs.GetValueOrDefault("state") ?? "" }.Select(Cell)));
        http.Response.Headers.CacheControl = "no-store";
        return Results.File(Encoding.UTF8.GetBytes(csv.ToString()), "text/csv", "mail-security.csv");
    }

    private static async Task<IResult> ReleaseAsync(Guid id, KellaDbContext db, HttpContext http, CancellationToken ct)
    {
        if (DashboardScope.From(http).Restricted) return Results.Forbid();
        var evidence = await Scoped(db, http, null).FirstOrDefaultAsync(e => e.Id == id && e.Type == EventTypes.MailFilterVerdict, ct);
        if (evidence is null) return Results.NotFound();
        var p = evidence.Attrs;
        return await RequestAsync(db, http, evidence, ActionKinds.ReleaseFilterMessage, new()
        {
            ["evidenceId"] = id.ToString("D"), ["adapter"] = p["adapter"], ["messageId"] = p["messageId"],
            ["recipient"] = p["recipient"], ["revision"] = p["revision"],
        }, ct);
    }

    private static async Task<IResult> PolicyAsync(Guid id, MailFilterPolicyInput input, KellaDbContext db, HttpContext http, CancellationToken ct)
    {
        if (DashboardScope.From(http).Restricted) return Results.Forbid();
        var evidence = await db.Events.AsNoTracking().FirstOrDefaultAsync(e => e.Id == id && e.Type == EventTypes.MailFilterHealth, ct);
        if (evidence is null) return Results.NotFound();
        var p = new Dictionary<string, string>
        {
            ["evidenceId"] = id.ToString("D"), ["adapter"] = evidence.Attrs["adapter"], ["expectedVersion"] = input.ExpectedVersion,
            ["spamThreshold"] = input.SpamThreshold.ToString("R", CultureInfo.InvariantCulture),
            ["rejectThreshold"] = input.RejectThreshold.ToString("R", CultureInfo.InvariantCulture),
        };
        if (!MailFilterControl.ValidParameters(ActionKinds.UpdateFilterPolicy, p)) return Results.BadRequest();
        return await RequestAsync(db, http, evidence, ActionKinds.UpdateFilterPolicy, p, ct);
    }

    private static async Task<IResult> RequestAsync(KellaDbContext db, HttpContext http, KellaEvent evidence, string kind,
        Dictionary<string, string> parameters, CancellationToken ct)
    {
        await using var transaction = await IpActionGate.LockServerAsync(db, evidence.ServerId, ct);
        var action = new KellaAction
        {
            OrganizationId = evidence.OrganizationId, ServerId = evidence.ServerId, Kind = kind, Params = parameters,
            Mode = ActionMode.Approval, Status = ActionStatus.PendingApproval, ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(15),
            RequestedBy = http.User.FindFirst("sub")?.Value ?? "unknown",
            Label = kind == ActionKinds.ReleaseFilterMessage ? "Release quarantined message" : "Update mail filter thresholds",
        };
        if (!await ActionPreconditions.CanTargetAsync(db, action, ct) ||
            await ActionPause.IsPausedAsync(db, evidence.OrganizationId, ct)) return Results.Conflict();
        var existing = await db.Actions.AsNoTracking().Where(a => a.ServerId == evidence.ServerId && a.Kind == kind &&
            (a.Status == ActionStatus.PendingApproval || a.Status == ActionStatus.Queued || a.Status == ActionStatus.Sent ||
             a.Status == ActionStatus.Succeeded)).Select(a => a.Params).ToListAsync(ct);
        if (existing.Any(p => p.GetValueOrDefault("evidenceId") == parameters["evidenceId"])) return Results.Conflict();
        db.Actions.Add(action);
        TenantEndpoints.Audit(db, evidence.OrganizationId, http, "mail-filter.action.requested", $"action:{action.Id}");
        await db.SaveChangesAsync(ct);
        if (transaction is not null) await transaction.CommitAsync(ct);
        return Results.Ok(new { action.Id });
    }
}
