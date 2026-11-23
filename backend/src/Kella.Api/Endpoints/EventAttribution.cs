using Kella.Core.Domain;

namespace Kella.Api.Endpoints;

public static class EventAttribution
{
    public static string Normalize(string identifier) => identifier.Trim().TrimEnd('.').ToLowerInvariant();

    public static void Apply(KellaEvent evt, IReadOnlyList<Asset> assets)
    {
        string? Value(params string[] keys) => keys.Select(k => evt.Attrs.GetValueOrDefault(k))
            .FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));

        var target = evt.Module switch
        {
            "mail" when evt.Type == Kella.Core.Events.EventTypes.MailFilterVerdict =>
                (AssetKind.Mailbox, evt.Attrs.GetValueOrDefault("direction") == "outgoing" ? Value("sender") : Value("recipient")),
            "mail" => (AssetKind.Mailbox, Value("sasl_username", "user", "sender", "mailbox")),
            "web" => (AssetKind.Site, Value("site")),
            "voice" => (AssetKind.SipTrunk, Value("trunk")),
            "database" => (AssetKind.Database, Value("database")),
            "container" => (AssetKind.Container, Value("container")),
            "kubernetes" => (AssetKind.Container, Value("workload")),
            _ => (AssetKind.Domain, (string?)null),
        };
        var eligible = assets.Where(a => a.OrganizationId == evt.OrganizationId && a.ServerId == evt.ServerId).ToList();
        Asset? Match(AssetKind kind, string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            var matches = eligible.Where(a => a.Kind == kind && Normalize(a.Identifier) == Normalize(value)).ToList();
            return matches.Count == 1 ? matches[0] : null;
        }
        var asset = Match(target.Item1, target.Item2);
        if (asset is null && evt.Module == "mail" && target.Item2 is { } identifier)
        {
            var domain = evt.Module == "mail" && identifier.Contains('@') ? identifier[(identifier.LastIndexOf('@') + 1)..]
                : null;
            asset = Match(AssetKind.Domain, domain);
        }
        if (evt.Module is not ("web" or "voice" or "database" or "container" or "kubernetes"))
            asset ??= Match(AssetKind.Domain, Value("domain"));
        if (asset is null) return;
        evt.TenantId = asset.TenantId;
        evt.WorkspaceId = asset.WorkspaceId;
        evt.AssetId = asset.Id;
    }
}
