using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Pipeline;

public static class MailFilterControl
{
    public static bool Supports(string kind) => kind is ActionKinds.ReleaseFilterMessage or ActionKinds.UpdateFilterPolicy;
    public static bool ValidParameters(string kind, IReadOnlyDictionary<string, string> p) =>
        Guid.TryParseExact(p.GetValueOrDefault("evidenceId"), "D", out _) &&
        MailFilterEvents.Key(p.GetValueOrDefault("adapter")) &&
        (kind == ActionKinds.ReleaseFilterMessage && p.Count == 5 &&
            MailFilterEvents.Key(p.GetValueOrDefault("messageId")) &&
            MailFilterEvents.Key(p.GetValueOrDefault("revision")) && MailFilterEvents.Mailbox(p.GetValueOrDefault("recipient")) ||
         kind == ActionKinds.UpdateFilterPolicy && p.Count == 5 &&
            MailFilterEvents.Key(p.GetValueOrDefault("expectedVersion")) && MailFilterEvents.ValidThresholds(p));

    public static async Task<KellaEvent?> LatestHealthAsync(KellaDbContext db, Guid server, string adapter, CancellationToken ct)
    {
        var cutoff = DateTimeOffset.UtcNow.AddMinutes(-5);
        var rows = await db.Events.AsNoTracking().Where(e => e.ServerId == server &&
            e.Type == EventTypes.MailFilterHealth && e.Ts >= cutoff && e.Ts <= DateTimeOffset.UtcNow)
            .OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id).Take(201).ToListAsync(ct);
        if (rows.Count > 200) return null;
        var matching = rows.Where(e => e.Attrs.GetValueOrDefault("adapter") == adapter).ToList();
        if (matching.Count == 0) return null;
        var latest = MailFilterObservations.Newest(matching);
        return latest.Ambiguous ? null : latest.Event;
    }

    public static async Task<bool> CanTargetAsync(KellaDbContext db, KellaAction action, CancellationToken ct)
    {
        if (action.Mode != ActionMode.Approval || !ValidParameters(action.Kind, action.Params)) return false;
        var adapter = action.Params["adapter"];
        var status = await LatestHealthAsync(db, action.ServerId, adapter, ct);
        if (status?.Attrs.GetValueOrDefault("status") != "available") return false;
        var capabilities = (status.Attrs.GetValueOrDefault("capabilities") ?? "").Split(',');
        var id = Guid.Parse(action.Params["evidenceId"]);
        if (action.Kind == ActionKinds.UpdateFilterPolicy)
        {
            var observed = await db.Events.AsNoTracking().FirstOrDefaultAsync(e => e.Id == id &&
                e.ServerId == action.ServerId && e.Type == EventTypes.MailFilterHealth, ct);
            return capabilities.Contains("policy") && observed?.Attrs.GetValueOrDefault("adapter") == adapter &&
                observed.Attrs.GetValueOrDefault("policyVersion") == action.Params["expectedVersion"] &&
                status.Attrs.GetValueOrDefault("policyVersion") == action.Params["expectedVersion"];
        }
        if (!capabilities.Contains("release") || !capabilities.Contains("quarantine")) return false;
        var evidence = await db.Events.AsNoTracking().FirstOrDefaultAsync(e => e.Id == id &&
            e.ServerId == action.ServerId && e.Type == EventTypes.MailFilterVerdict, ct);
        if (evidence is null || evidence.Ts < DateTimeOffset.UtcNow.AddDays(-30) ||
            evidence.Attrs.GetValueOrDefault("state") != "held" ||
            action.Params.Any(p => p.Key != "evidenceId" && evidence.Attrs.GetValueOrDefault(p.Key) != p.Value)) return false;
        var newer = await db.Events.AsNoTracking().Where(e => e.ServerId == action.ServerId &&
            e.Type == EventTypes.MailFilterVerdict && e.Ts >= evidence.Ts)
            .OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id).Take(10001).ToListAsync(ct);
        if (newer.Count > 10000) return false;
        var matching = newer.Where(e => e.Attrs.GetValueOrDefault("adapter") == adapter &&
            e.Attrs.GetValueOrDefault("messageId") == action.Params["messageId"] &&
            e.Attrs.GetValueOrDefault("recipient") == action.Params["recipient"]).ToList();
        if (matching.Count == 0) return false;
        var latest = MailFilterObservations.Newest(matching);
        return !latest.Ambiguous && latest.Event.Id == evidence.Id;
    }
}
