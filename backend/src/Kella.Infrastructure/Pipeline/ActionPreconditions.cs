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
        if (server is null) return false;
        var organization = await db.Organizations.AsNoTracking().SingleOrDefaultAsync(o => o.Id == action.OrganizationId, ct);
        return organization is not null && Allows(action.Kind, action.Params, server.PublicIp,
            OrganizationIpAllowlist.Read(organization.Settings));
    }

    public static bool Allows(string kind, IReadOnlyDictionary<string, string> parameters, string? serverIp = null,
        IReadOnlyList<string>? allowlist = null)
    {
        switch (kind)
        {
            case ActionKinds.BlockIp:
                return parameters.TryGetValue("ip", out var ip) && IPAddress.TryParse(ip, out var target) &&
                    !OrganizationIpAllowlist.Contains(allowlist, target) &&
                    IsBlockable(target, serverIp) && ValidTtl(parameters);
            case ActionKinds.UnblockIp:
                return parameters.TryGetValue("ip", out var address) && IPAddress.TryParse(address, out _);
            case ActionKinds.HoldSender:
                return ValidSender(parameters) && ValidTtl(parameters);
            case ActionKinds.ReleaseSender:
                return ValidSender(parameters);
            case ActionKinds.ResetMailboxPassword:
                return parameters.Count == 1 && ValidSender(parameters) &&
                    parameters["sender"].IndexOfAny(['*', '?', '[', ']']) < 0;
            case ActionKinds.DeleteHeldMessages:
                return parameters.Count == 2 && ValidSender(parameters) &&
                    parameters.TryGetValue("queueId", out var queueId) && QueueIdPattern().IsMatch(queueId);
            case ActionKinds.RunCheck:
                return parameters.Count == 1 && parameters.TryGetValue("name", out var name) &&
                    name is "proc" or "auth-log" or "mail-log";
            default:
                return false;
        }
    }

    private static bool IsBlockable(IPAddress target, string? serverIp)
    {
        if (target.IsIPv4MappedToIPv6) target = target.MapToIPv4();
        if ((target.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && target.ScopeId != 0) || IPAddress.IsLoopback(target) ||
            target.Equals(IPAddress.Any) || target.Equals(IPAddress.IPv6Any)) return false;
        if (!IPAddress.TryParse(serverIp, out var ownIp)) return true;
        return !target.Equals(ownIp.IsIPv4MappedToIPv6 ? ownIp.MapToIPv4() : ownIp);
    }

    private static bool ValidTtl(IReadOnlyDictionary<string, string> parameters) =>
        !parameters.TryGetValue("ttlSec", out var ttl) ||
        (int.TryParse(ttl, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) && seconds > 0);

    private static bool ValidSender(IReadOnlyDictionary<string, string> parameters) =>
        parameters.TryGetValue("sender", out var sender) && sender is { Length: <= 254 } &&
        SenderPattern().IsMatch(sender);

    [GeneratedRegex(@"\A[A-Za-z0-9.!#*+/=?^_%{}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\z")]
    private static partial Regex SenderPattern();

    [GeneratedRegex(@"\A[A-Za-z0-9]{15,64}\z")]
    private static partial Regex QueueIdPattern();
}
