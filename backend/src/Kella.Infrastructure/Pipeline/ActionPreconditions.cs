using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Pipeline;

public static partial class ActionPreconditions
{
    public static async Task<bool> CanTargetAsync(KellaDbContext db, KellaAction action, CancellationToken ct)
    {
        var server = await db.Servers.AsNoTracking()
            .Where(s => s.Id == action.ServerId && s.Status != ServerStatus.Disabled)
            .Select(s => new { s.PublicIp }).SingleOrDefaultAsync(ct);
        return server is not null && Allows(action.Kind, action.Params, server.PublicIp);
    }

    public static bool Allows(string kind, IReadOnlyDictionary<string, string> parameters, string? serverIp = null)
    {
        switch (kind)
        {
            case ActionKinds.BlockIp:
                return parameters.TryGetValue("ip", out var ip) && IPAddress.TryParse(ip, out var target) &&
                    !IPAddress.IsLoopback(target) && !target.Equals(IPAddress.Any) && !target.Equals(IPAddress.IPv6Any) &&
                    (!IPAddress.TryParse(serverIp, out var ownIp) || !target.Equals(ownIp)) && ValidTtl(parameters);
            case ActionKinds.UnblockIp:
                return parameters.TryGetValue("ip", out var address) && IPAddress.TryParse(address, out _);
            case ActionKinds.HoldSender:
                return ValidSender(parameters) && ValidTtl(parameters);
            case ActionKinds.ReleaseSender:
                return ValidSender(parameters);
            default:
                return false;
        }
    }

    private static bool ValidTtl(IReadOnlyDictionary<string, string> parameters) =>
        !parameters.TryGetValue("ttlSec", out var ttl) ||
        (int.TryParse(ttl, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) && seconds > 0);

    private static bool ValidSender(IReadOnlyDictionary<string, string> parameters) =>
        parameters.TryGetValue("sender", out var sender) && sender is { Length: <= 254 } &&
        SenderPattern().IsMatch(sender);

    [GeneratedRegex(@"\A[A-Za-z0-9.!#*+/=?^_%{}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\z")]
    private static partial Regex SenderPattern();
}
