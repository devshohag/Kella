using System.Net;

namespace Kella.Infrastructure.Pipeline;

public static class MailSendingAddress
{
    public static string Key(Guid serverId) => $"mail.sending_ip:{serverId:D}";

    public static string? Parse(string value)
    {
        if (value.Length is < 1 or > 45 || value.Contains('%') || !IPAddress.TryParse(value, out var address)) return null;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.Broadcast) ||
            IPAddress.IsLoopback(address) || address.IsIPv6Multicast || address.IsIPv6LinkLocal ||
            (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && address.GetAddressBytes()[0] >= 224))
            return null;
        return address.ToString();
    }
}
