using System.Net;
using System.Net.Sockets;

namespace Identity.Api.Limits;

internal static class ClientAddressPartition
{
    private const int NetworkPrefixBytes = 8;
    private const string UnknownAddress = "unknown";

    public static string From(IPAddress? address)
    {
        if (address is null)
        {
            return UnknownAddress;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4().ToString();
        }

        return address.AddressFamily == AddressFamily.InterNetworkV6
            ? Convert.ToHexString(address.GetAddressBytes(), 0, NetworkPrefixBytes)
            : address.ToString();
    }
}
