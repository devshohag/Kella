using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Pipeline;

public static class ActionLifecycleHelper
{
    public static async Task MarkActionSucceededAsync(KellaDbContext db, KellaAction action, CancellationToken ct = default)
    {
        action.Status = ActionStatus.Succeeded;
        action.ExecutedAt = DateTimeOffset.UtcNow;
        if (action.Kind is ActionKinds.ResumeContainer or ActionKinds.ResumeRollout && Guid.TryParse(action.Params.GetValueOrDefault("controlId"), out var pause))
        {
            var kind = action.Kind == ActionKinds.ResumeContainer ? ActionKinds.PauseContainer : ActionKinds.PauseRollout;
            var original = await db.Actions.SingleOrDefaultAsync(a => a.Id == pause && a.ServerId == action.ServerId && a.Kind == kind &&
                (a.Status == ActionStatus.Succeeded || a.Status == ActionStatus.Failed), ct);
            if (original is not null) original.Status = ActionStatus.Reverted;
        }
        if (action.Kind == ActionKinds.RestoreVoiceTrunk && Guid.TryParse(action.Params.GetValueOrDefault("controlId"), out var restriction))
        {
            var previous = await db.Actions.SingleOrDefaultAsync(a => a.Id == restriction && a.IncidentId == action.IncidentId &&
                a.ServerId == action.ServerId && a.Kind == ActionKinds.RestrictVoiceTrunk && a.Status == ActionStatus.Succeeded, ct);
            if (previous is not null) previous.Status = ActionStatus.Reverted;
        }

        if (action.Kind is ActionKinds.UnblockIp or ActionKinds.RestoreSiteCpu or ActionKinds.RestoreSiteFile &&
            action.Params.TryGetValue("revertsActionId", out var raw) &&
            Guid.TryParse(raw, out var originalId))
        {
            var originalKind = action.Kind switch
            {
                ActionKinds.UnblockIp => ActionKinds.BlockIp,
                ActionKinds.RestoreSiteCpu => ActionKinds.CapSiteCpu,
                _ => ActionKinds.QuarantineSiteFile
            };
            var original = await db.Actions.SingleOrDefaultAsync(a => a.Id == originalId &&
                a.OrganizationId == action.OrganizationId && a.ServerId == action.ServerId &&
                a.Kind == originalKind && a.Status == ActionStatus.Succeeded, ct);
            if (original is not null)
            {
                original.Status = ActionStatus.Reverted;
                original.UpdatedAt = action.ExecutedAt.Value;
            }
        }

        if (action.Kind == ActionKinds.ReleaseSender && action.Params.TryGetValue("sender", out var sender))
        {
            var priorHolds = await db.Actions
                .Where(a => a.OrganizationId == action.OrganizationId &&
                            a.ServerId == action.ServerId && a.Kind == ActionKinds.HoldSender &&
                            (a.Status == ActionStatus.Succeeded || a.Status == ActionStatus.Sent || a.Status == ActionStatus.Queued))
                .ToListAsync(ct);

            foreach (var h in priorHolds)
            {
                if (h.Params.TryGetValue("sender", out var s) && string.Equals(s, sender, StringComparison.OrdinalIgnoreCase))
                {
                    h.Status = ActionStatus.Reverted;
                }
            }
        }
    }
}
