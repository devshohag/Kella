using System.Net;
using System.Net.Sockets;

namespace Kella.Infrastructure.Pipeline;

public static class OrganizationIpAllowlist
{
    public const string Setting = "actions.ip_allowlist";
    public const int MaxEntries = 256;

    public static string[] Read(IReadOnlyDictionary<string, string> settings) =>
        settings.GetValueOrDefault(Setting)?.Split(',', StringSplitOptions.RemoveEmptyEntries) ?? [];

    public static bool TryParse(string? input, out IPNetwork network)
    {
        network = default;
        if (string.IsNullOrWhiteSpace(input) || input.Length > 64 || input.Contains('%')) return false;
        if (input.Contains('/')) return IPNetwork.TryParse(input, out network);
        if (!IPAddress.TryParse(input, out var ip)) return false;
        network = new IPNetwork(ip, ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);
        return true;
    }

    public static bool Contains(IReadOnlyList<string>? entries, IPAddress target)
    {
        if (entries is null) return false;
        var equivalent = target.IsIPv4MappedToIPv6 ? target.MapToIPv4() :
            target.AddressFamily == AddressFamily.InterNetwork ? target.MapToIPv6() : target;
        foreach (var entry in entries)
        {
            if (TryParse(entry, out var network) &&
                ((network.BaseAddress.AddressFamily == target.AddressFamily && network.Contains(target)) ||
                 (network.BaseAddress.AddressFamily == equivalent.AddressFamily && network.Contains(equivalent))))
                return true;
        }
        return false;
    }
}
