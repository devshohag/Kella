using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.HttpOverrides;

namespace Kella.Api;

/// <summary>
/// Forwarded-header trust for the Caddy reverse proxy (Lite step L0,
/// docs/REVIEW-2026-11-19.md §1). Only the configured proxy network may supply
/// the client address; everyone else's X-Forwarded-For is ignored.
/// </summary>
public static class ForwardedHeadersSetup
{
    public const string ProxyNetworkKey = "Kella:ForwardedHeaders:ProxyNetwork";

    public static ForwardedHeadersOptions CreateOptions(string proxyNetwork)
    {
        if (!System.Net.IPNetwork.TryParse(proxyNetwork, out var trustedProxyNetwork))
            throw new InvalidOperationException(
                $"{ProxyNetworkKey} '{proxyNetwork}' is not a valid CIDR network.");
        var options = new ForwardedHeadersOptions
        {
            ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto,
            ForwardLimit = 1,
        };
        options.KnownIPNetworks.Clear();
        options.KnownProxies.Clear();
        options.KnownIPNetworks.Add(trustedProxyNetwork);
        return options;
    }
}
