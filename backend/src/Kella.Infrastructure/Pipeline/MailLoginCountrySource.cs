using System.Net;
using System.Net.Sockets;

namespace Kella.Infrastructure.Pipeline;

public interface IMailLoginCountrySource
{
    string? FindCountry(IPAddress address);
}

public sealed class MailLoginCountrySource : IMailLoginCountrySource
{
    private readonly Dictionary<IPNetwork, string> _countries = [];
    private readonly int[] _ipv4Prefixes;
    private readonly int[] _ipv6Prefixes;

    public MailLoginCountrySource(string? path)
    {
        if (!string.IsNullOrWhiteSpace(path))
        {
            var lineNumber = 0;
            foreach (var line in File.ReadLines(path))
            {
                lineNumber++;
                if (string.IsNullOrWhiteSpace(line) || line.TrimStart().StartsWith('#')) continue;
                var fields = line.Split(',', StringSplitOptions.TrimEntries);
                if (fields.Length != 2 || !IPNetwork.TryParse(fields[0], out var network) ||
                    network.BaseAddress.IsIPv4MappedToIPv6 || NormalizeCode(fields[1]) is not { } country ||
                    !_countries.TryAdd(network, country))
                    throw new InvalidDataException($"Invalid mail geolocation entry at line {lineNumber}.");
            }
        }
        _ipv4Prefixes = Prefixes(AddressFamily.InterNetwork);
        _ipv6Prefixes = Prefixes(AddressFamily.InterNetworkV6);
    }

    public static string? NormalizeCode(string? value)
    {
        var code = value?.Trim().ToUpperInvariant();
        if (code is not { Length: 2 } || !code.All(char.IsAsciiLetterUpper) || code is "XX" or "ZZ") return null;
        return code;
    }

    public string? FindCountry(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address)) return null;
        var ipv4 = address.AddressFamily == AddressFamily.InterNetwork;
        Span<byte> original = stackalloc byte[16];
        Span<byte> network = stackalloc byte[16];
        address.TryWriteBytes(original, out var length);
        if (ipv4 && (original[0] is 0 or 10 or 127 or >= 224 ||
            (original[0] == 169 && original[1] == 254) ||
            (original[0] == 172 && original[1] is >= 16 and <= 31) ||
            (original[0] == 192 && original[1] == 168) ||
            (original[0] == 100 && original[1] is >= 64 and <= 127))) return null;
        if (!ipv4 && (address.IsIPv6LinkLocal || address.IsIPv6UniqueLocal || address.IsIPv6Multicast ||
            address.Equals(IPAddress.IPv6Any))) return null;

        foreach (var prefix in ipv4 ? _ipv4Prefixes : _ipv6Prefixes)
        {
            original[..length].CopyTo(network);
            var fullBytes = prefix / 8;
            var partialBits = prefix % 8;
            if (partialBits > 0) network[fullBytes++] &= (byte)(0xff << (8 - partialBits));
            network[fullBytes..length].Clear();
            if (_countries.TryGetValue(new IPNetwork(new IPAddress(network[..length]), prefix), out var country))
                return country;
        }
        return null;
    }

    private int[] Prefixes(AddressFamily family) => _countries.Keys.Where(network => network.BaseAddress.AddressFamily == family)
        .Select(network => network.PrefixLength).Distinct().OrderDescending().ToArray();
}
