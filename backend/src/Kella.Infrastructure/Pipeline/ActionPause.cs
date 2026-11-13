using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Pipeline;

public static class ActionPause
{
    public const string Setting = "actions.paused";

    public static bool IsPaused(Organization organization) =>
        organization.Settings.TryGetValue(Setting, out var value) && value == "true";

    public static async Task<bool> IsPausedAsync(KellaDbContext db, Guid organizationId, CancellationToken ct)
    {
        var organization = await db.Organizations.AsNoTracking().SingleOrDefaultAsync(o => o.Id == organizationId, ct);
        return organization is not null && IsPaused(organization);
    }

    public static bool IsRecovery(string kind) => kind is ActionKinds.ReleaseSender or ActionKinds.UnblockIp;
}
