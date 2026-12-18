using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Rules;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Infrastructure.Pipeline;

public static partial class ActionPreconditions
{
    public static async Task<bool> CanTargetAsync(KellaDbContext db, KellaAction action, CancellationToken ct)
    {
        var server = await db.Servers.AsNoTracking()
            .Where(s => s.Id == action.ServerId && s.Status != ServerStatus.Disabled)
            .Select(s => new { s.PublicIp, s.Capabilities, s.Os }).SingleOrDefaultAsync(ct);
        if (server is null) return false;
        var organization = await db.Organizations.AsNoTracking().SingleOrDefaultAsync(o => o.Id == action.OrganizationId, ct);
        if (organization is null || !Allows(action.Kind, action.Params, server.PublicIp,
            OrganizationIpAllowlist.Read(organization.Settings))) return false;
        if (MailFilterControl.Supports(action.Kind))
            return await MailFilterControl.CanTargetAsync(db, action, ct);
        if (ActionKinds.IsInfrastructure(action.Kind))
        {
            var kube = action.Kind is ActionKinds.PauseRollout or ActionKinds.ResumeRollout;
            if ((server.Os == "kubernetes") != kube || action.Mode != ActionMode.Approval) return false;
            var assetId = Guid.Parse(action.Params["assetId"]);
            var target = action.Params["target"];
            var identifier = kube ? target.Replace("/", "/deployment/", StringComparison.Ordinal) : target;
            if (!await db.Assets.AnyAsync(a => a.Id == assetId && a.ServerId == action.ServerId && a.Kind == AssetKind.Container && a.Identifier == identifier, ct))
                return false;
            var control = Guid.Parse(action.Params["controlId"]);
            if (ActionPause.IsRecovery(action.Kind))
            {
                var originalKind = kube ? ActionKinds.PauseRollout : ActionKinds.PauseContainer;
                var original = await db.Actions.AsNoTracking().SingleOrDefaultAsync(a => a.Id == control && a.ServerId == action.ServerId &&
                    a.Kind == originalKind && (a.Status == ActionStatus.Succeeded || a.Status == ActionStatus.Failed), ct);
                return original is not null && action.Params.All(p => original.Params.GetValueOrDefault(p.Key) == p.Value);
            }
            if (control != action.Id || server.Capabilities.GetValueOrDefault(kube ? "executor.rollout_control" : "executor.container_control") != "available")
                return false;
            var observation = await LatestInfrastructureTargetAsync(db, action.ServerId, assetId, kube, ct);
            return observation is not null && observation.Attrs.GetValueOrDefault("uid") == action.Params["uid"] &&
                observation.Attrs.GetValueOrDefault("responseEnabled") == "true" &&
                observation.Attrs.GetValueOrDefault(kube ? "paused" : "state") == (kube ? "false" : "running");
        }
        if (action.Kind == ActionKinds.BlockIp && (server.Capabilities.GetValueOrDefault("platform.windows") == "available" ||
            action.Params.GetValueOrDefault("scope") == "windows-rdp"))
        {
            var rdp = await db.Incidents.AsNoTracking().SingleOrDefaultAsync(i => i.Id == action.IncidentId &&
                i.ServerId == action.ServerId && i.Status != IncidentStatus.Resolved, ct);
            return rdp is not null && rdp.Type == $"{WindowsRdpRule.RuleCode}:{action.Params["ip"]}" &&
                server.Capabilities.GetValueOrDefault("platform.windows") == "available" && action.Params.GetValueOrDefault("scope") == "windows-rdp" &&
                action.Mode == ActionMode.Approval && action.Params.GetValueOrDefault("ttlSec") == "900" &&
                server.Capabilities.GetValueOrDefault("executor.windows_rdp_firewall") == "available" &&
                RulePolicy.Resolve(organization.Settings, WindowsRdpRule.RuleCode, rdp.WorkspaceId, rdp.TenantId)
                    is RulePolicy.Enforce or RulePolicy.ApprovalRequired &&
                RulePolicy.AllowsAction(organization.Settings, WindowsRdpRule.RuleCode, rdp.WorkspaceId, rdp.TenantId, action.Kind);
        }
        if (action.Kind is ActionKinds.RestrictVoiceTrunk or ActionKinds.RestoreVoiceTrunk)
        {
            var voice = await db.Incidents.AsNoTracking().SingleOrDefaultAsync(i => i.Id == action.IncidentId &&
                i.ServerId == action.ServerId, ct);
            if (voice is null || !TryIncidentAssetId(voice.Type, TollFraudRule.RuleCode, out var assetId) ||
                !await db.Assets.AnyAsync(a => a.Id == assetId && a.Kind == AssetKind.SipTrunk && a.ServerId == action.ServerId &&
                    a.Identifier == action.Params["trunk"] && a.TenantId == voice.TenantId &&
                    a.WorkspaceId == voice.WorkspaceId, ct)) return false;
            var original = Guid.Parse(action.Params["controlId"]);
            if (action.Kind == ActionKinds.RestrictVoiceTrunk)
                return original == action.Id && voice.Status != IncidentStatus.Resolved &&
                    server.Capabilities.GetValueOrDefault("executor.voice_trunk") == "available" &&
                    RulePolicy.Resolve(organization.Settings, TollFraudRule.RuleCode, voice.WorkspaceId, voice.TenantId)
                        is RulePolicy.Enforce or RulePolicy.ApprovalRequired;
            return await db.Actions.AnyAsync(a => a.Id == original && a.IncidentId == voice.Id &&
                a.ServerId == action.ServerId && a.Kind == ActionKinds.RestrictVoiceTrunk && a.Status == ActionStatus.Succeeded, ct);
        }
        if (action.Kind is ActionKinds.QuarantineSiteFile or ActionKinds.RestoreSiteFile)
        {
            var malware = await db.Incidents.AsNoTracking().SingleOrDefaultAsync(i => i.Id == action.IncidentId, ct);
            if (malware is null || !TryIncidentAssetId(malware.Type, "web.malware", out var assetId) ||
                !await db.Assets.AnyAsync(a => a.Id == assetId && a.Kind == AssetKind.Site && a.ServerId == action.ServerId &&
                    a.Identifier == action.Params["site"] && a.WorkspaceId == malware.WorkspaceId &&
                    a.TenantId == malware.TenantId, ct)) return false;
            if (action.Kind == ActionKinds.QuarantineSiteFile)
            {
                var evidence = await db.Findings.AsNoTracking().Where(f => f.IncidentId == malware.Id &&
                    f.RuleCode == WebMalwareRule.RuleCode && f.ServerId == action.ServerId).Select(f => f.Evidence).ToListAsync(ct);
                return evidence.Any(row => action.Params.All(p => row.GetValueOrDefault(p.Key) == p.Value));
            }
            if (!Guid.TryParse(action.Params.GetValueOrDefault("revertsActionId"), out var originalId)) return false;
            var original = await db.Actions.AsNoTracking().SingleOrDefaultAsync(a => a.Id == originalId && a.IncidentId == malware.Id &&
                a.ServerId == action.ServerId && a.Kind == ActionKinds.QuarantineSiteFile && a.Status == ActionStatus.Succeeded, ct);
            return original is not null && original.Params.All(p => action.Params.GetValueOrDefault(p.Key) == p.Value);
        }
        if (action.Kind != ActionKinds.CapSiteCpu) return true;
        var incident = await db.Incidents.AsNoTracking().SingleOrDefaultAsync(i => i.Id == action.IncidentId, ct);
        return incident is not null &&
            RulePolicy.Resolve(organization.Settings, "web.spike", incident.WorkspaceId, incident.TenantId)
                is RulePolicy.Enforce or RulePolicy.ApprovalRequired &&
            organization.Settings.GetValueOrDefault(RulePolicy.PlaybookKey("web.spike", null))
                ?.Split(',').Contains(ActionKinds.CapSiteCpu) == true &&
            RulePolicy.AllowsAction(organization.Settings, "web.spike", incident.WorkspaceId, incident.TenantId, action.Kind) &&
            await HasSiteCpuTargetAsync(db, action.ServerId,
            incident.WorkspaceId, incident.TenantId, action.Params["site"], ct);
    }

    public static async Task<bool> HasSiteCpuTargetAsync(KellaDbContext db, Guid serverId,
        Guid? workspaceId, Guid? tenantId, string site, CancellationToken ct)
    {
        var asset = await db.Assets.AsNoTracking().Where(a => a.ServerId == serverId && a.Kind == AssetKind.Site &&
            a.WorkspaceId == workspaceId && a.TenantId == tenantId && a.Identifier == site)
            .Select(a => a.Id).Take(2).ToListAsync(ct);
        if (asset.Count != 1) return false;
        var cutoff = DateTimeOffset.UtcNow.AddMinutes(-10);
        var latest = await db.Events.AsNoTracking().Where(e => e.ServerId == serverId && e.AssetId == asset[0] && e.Ts >= cutoff &&
            e.WorkspaceId == workspaceId && e.TenantId == tenantId && e.Type == EventTypes.WebSourceStatus)
            .OrderByDescending(e => e.Ts).FirstOrDefaultAsync(ct);
        return latest?.Attrs.GetValueOrDefault("cpuConfigured") == "true" &&
            latest.Attrs.GetValueOrDefault("status") == "enabled";
    }

    public static bool Allows(string kind, IReadOnlyDictionary<string, string> parameters, string? serverIp = null,
        IReadOnlyList<string>? allowlist = null)
    {
        switch (kind)
        {
            case ActionKinds.ReleaseFilterMessage:
            case ActionKinds.UpdateFilterPolicy:
                return MailFilterControl.ValidParameters(kind, parameters);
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
                    name is "proc" or "auth-log" or "mail-log" or "windows-security-log" or "windows-system-log" or "windows-defender-log";
            case ActionKinds.CapSiteCpu:
            case ActionKinds.RestoreSiteCpu:
                return parameters.Count == 2 && parameters.TryGetValue("site", out var site) &&
                    site.Length <= 200 && SitePattern().IsMatch(site) && parameters.TryGetValue("pct", out var pct) &&
                    int.TryParse(pct, NumberStyles.None, CultureInfo.InvariantCulture, out var quota) && quota is >= 10 and <= 90;
            case ActionKinds.QuarantineSiteFile:
            case ActionKinds.RestoreSiteFile:
                return (parameters.Count == 3 || (kind == ActionKinds.RestoreSiteFile && parameters.Count == 4 &&
                        Guid.TryParse(parameters.GetValueOrDefault("revertsActionId"), out _))) &&
                    parameters.GetValueOrDefault("site") is { Length: <= 253 } hostname && SitePattern().IsMatch(hostname) &&
                    WebMalwareRule.ValidFile(parameters.GetValueOrDefault("path"), parameters.GetValueOrDefault("sha256"));
            case ActionKinds.RestrictVoiceTrunk:
            case ActionKinds.RestoreVoiceTrunk:
                return parameters.Count == 2 && parameters.GetValueOrDefault("trunk") is { Length: <= 64 } trunk &&
                    VoiceTrunkKey().IsMatch(trunk) && Guid.TryParseExact(parameters.GetValueOrDefault("controlId"), "D", out _);
            case ActionKinds.PauseContainer:
            case ActionKinds.ResumeContainer:
            case ActionKinds.PauseRollout:
            case ActionKinds.ResumeRollout:
                if (parameters.Count != 4 || !Guid.TryParseExact(parameters.GetValueOrDefault("controlId"), "D", out _) ||
                    !Guid.TryParseExact(parameters.GetValueOrDefault("assetId"), "D", out _) ||
                    !parameters.TryGetValue("target", out var identity) || !parameters.TryGetValue("uid", out var uid)) return false;
                if (kind is ActionKinds.PauseContainer or ActionKinds.ResumeContainer)
                    return InfrastructureEvents.Key().IsMatch(identity) && InfrastructureEvents.DockerId().IsMatch(uid);
                var segments = identity.Split('/');
                return segments.Length == 2 && InfrastructureEvents.Label().IsMatch(segments[0]) &&
                    InfrastructureEvents.KubernetesName().IsMatch(segments[1]) && Guid.TryParseExact(uid, "D", out _);
            default:
                return false;
        }
    }

    public static Task<KellaEvent?> LatestInfrastructureTargetAsync(KellaDbContext db, Guid server, Guid asset, bool kube, CancellationToken ct)
    {
        var start = DateTimeOffset.UtcNow.AddMinutes(-5);
        var type = kube ? EventTypes.KubernetesInventory : EventTypes.DockerInventory;
        return db.Events.AsNoTracking().Where(e => e.ServerId == server && e.AssetId == asset && e.Type == type && e.Ts >= start)
            .OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id).FirstOrDefaultAsync(ct);
    }

    public static bool TryIncidentAssetId(string incidentType, string rule, out Guid id)
    {
        id = default;
        if (!incidentType.StartsWith(rule + ":", StringComparison.Ordinal)) return false;
        var value = incidentType.AsSpan(rule.Length + 1);
        var separator = value.IndexOf(':');
        return Guid.TryParseExact(separator < 0 ? value : value[..separator], "N", out id);
    }

    private static bool IsBlockable(IPAddress target, string? serverIp)
    {
        if (target.IsIPv4MappedToIPv6) target = target.MapToIPv4();
        if ((target.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && target.ScopeId != 0) ||
            IPAddress.IsLoopback(target) || target.Equals(IPAddress.Any) || target.Equals(IPAddress.IPv6Any) ||
            IsPrivateOrReserved(target)) return false;
        if (!IPAddress.TryParse(serverIp, out var ownIp)) return true;
        return !target.Equals(ownIp.IsIPv4MappedToIPv6 ? ownIp.MapToIPv4() : ownIp);
    }

    private static bool IsPrivateOrReserved(IPAddress target)
    {
        var bytes = target.GetAddressBytes();
        if (target.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return bytes[0] == 0 || bytes[0] == 10 ||
                (bytes[0] == 100 && (bytes[1] & 0xc0) == 64) ||
                (bytes[0] == 169 && bytes[1] == 254) ||
                (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
                (bytes[0] == 192 && bytes[1] == 0 && bytes[2] == 0) ||
                (bytes[0] == 192 && bytes[1] == 168) ||
                (bytes[0] == 198 && (bytes[1] & 0xfe) == 18) ||
                bytes[0] >= 224;
        }
        return (bytes[0] & 0xfe) == 0xfc || // unique-local fc00::/7
            (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80) || // link-local fe80::/10
            bytes[0] == 0xff; // multicast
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

    [GeneratedRegex(@"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\z")]
    private static partial Regex SitePattern();

    [GeneratedRegex(@"\A[a-z0-9][a-z0-9_-]{0,63}\z")]
    private static partial Regex VoiceTrunkKey();
}
