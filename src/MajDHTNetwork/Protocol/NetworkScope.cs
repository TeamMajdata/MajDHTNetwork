using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>Classifies IP addresses by routing scope and compares their network prefixes.</summary>
    public static class NetworkScope
    {
        /// <summary>The routing scope of an address.</summary>
        public enum Scope
        {
            /// <summary>A host-local loopback address.</summary>
            Loopback,
            /// <summary>A link-local address.</summary>
            LinkLocal,
            /// <summary>A private, carrier-grade NAT or unique-local address.</summary>
            Private,
            /// <summary>A globally routed address.</summary>
            Global
        }

        /// <summary>Copies an address from its bytes, so defensive copies do not format and parse text.</summary>
        /// <param name="address">The address to copy.</param>
        /// <returns>An independent equal address, including the IPv6 scope identifier.</returns>
        public static IPAddress CopyAddress(IPAddress address)
        {
            return address.AddressFamily == AddressFamily.InterNetworkV6
                ? new IPAddress(address.GetAddressBytes(), address.ScopeId)
                : new IPAddress(address.GetAddressBytes());
        }

        /// <summary>Copies an endpoint from its address bytes and port, so callers and handlers cannot mutate cached endpoints.</summary>
        /// <param name="endpoint">The endpoint to copy.</param>
        /// <returns>An independent equal endpoint.</returns>
        public static IPEndPoint CopyEndpoint(IPEndPoint endpoint)
        {
            return new IPEndPoint(CopyAddress(endpoint.Address), endpoint.Port);
        }

        /// <summary>Checks and copies endpoints of remote nodes that an application supplied.</summary>
        /// <param name="endpoints">The endpoints, or null for none.</param>
        /// <param name="limit">The maximum number of endpoints.</param>
        /// <param name="name">The name of the option or parameter that holds them.</param>
        /// <returns>An owned copy.</returns>
        /// <exception cref="ArgumentException">There are too many endpoints, or one has no unicast address or no port.</exception>
        internal static List<IPEndPoint> CopyRemoteEndpoints(IEnumerable<IPEndPoint>? endpoints, int limit, string name)
        {
            var result = new List<IPEndPoint>();
            foreach (var endpoint in endpoints ?? Array.Empty<IPEndPoint>())
            {
                if (endpoint == null || endpoint.Port < 1 || endpoint.Port > 65535 || !IsUnicast(endpoint.Address))
                {
                    throw new ArgumentException("Endpoints of remote nodes require a unicast address and a non-zero port.", name);
                }
                if (result.Count == limit)
                {
                    throw new ArgumentException("At most " + limit + " endpoints of remote nodes are allowed.", name);
                }
                result.Add(CopyEndpoint(endpoint));
            }
            return result;
        }

        /// <summary>Checks whether an address can identify one remote interface.</summary>
        /// <param name="address">The address to inspect.</param>
        /// <returns>Whether the address is a canonical unicast address.</returns>
        public static bool IsUnicast(IPAddress address)
        {
            if (address.AddressFamily != AddressFamily.InterNetwork && address.AddressFamily != AddressFamily.InterNetworkV6)
            {
                return false;
            }
            var isUnspecified = address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
            var isBroadcast = address.Equals(IPAddress.None) || address.Equals(IPAddress.Broadcast);
            if (isUnspecified || isBroadcast || address.IsIPv6Multicast)
            {
                return false;
            }
            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                var first = address.GetAddressBytes()[0];
                return first < 224;
            }
            return true;
        }

        /// <summary>Checks whether an address is a wildcard listener address.</summary>
        /// <param name="address">The address to inspect.</param>
        /// <returns>Whether the address is the IPv4 or IPv6 wildcard.</returns>
        public static bool IsWildcard(IPAddress address)
        {
            return address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
        }

        /// <summary>Classifies an address by routing scope.</summary>
        /// <param name="address">The unicast address.</param>
        /// <returns>The routing scope.</returns>
        public static Scope Classify(IPAddress address)
        {
            if (address.IsIPv4MappedToIPv6)
            {
                address = address.MapToIPv4();
            }
            if (IPAddress.IsLoopback(address))
            {
                return Scope.Loopback;
            }
            var bytes = address.GetAddressBytes();
            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                if (bytes[0] == 169 && bytes[1] == 254)
                {
                    return Scope.LinkLocal;
                }
                var isPrivate10 = bytes[0] == 10;
                var isPrivate172 = bytes[0] == 172 && (bytes[1] & 0xf0) == 16;
                var isPrivate192 = bytes[0] == 192 && bytes[1] == 168;
                var isCarrierGradeNat = bytes[0] == 100 && (bytes[1] & 0xc0) == 64;
                if (isPrivate10 || isPrivate172 || isPrivate192 || isCarrierGradeNat)
                {
                    return Scope.Private;
                }
                return Scope.Global;
            }
            if (address.IsIPv6LinkLocal)
            {
                return Scope.LinkLocal;
            }
            if ((bytes[0] & 0xfe) == 0xfc || address.IsIPv6SiteLocal)
            {
                return Scope.Private;
            }
            return Scope.Global;
        }

        /// <summary>Gets a stable key for the operator network of an address, matching <see cref="SameNetwork"/>.</summary>
        /// <param name="address">The address.</param>
        /// <returns>The IPv4 /24 or IPv6 /32 prefix for non-loopback addresses, or the exact loopback address.</returns>
        public static string NetworkKey(IPAddress address)
        {
            if (address.IsIPv4MappedToIPv6)
            {
                address = address.MapToIPv4();
            }
            if (IPAddress.IsLoopback(address))
            {
                return address.ToString();
            }
            var bytes = address.GetAddressBytes();
            var prefix = PrefixBytes(address.AddressFamily);
            Array.Clear(bytes, prefix, bytes.Length - prefix);
            return new IPAddress(bytes) + (address.AddressFamily == AddressFamily.InterNetwork ? "/24" : "/32");
        }

        /// <summary>Checks whether Sybil diversity limits apply to an address.</summary>
        /// <param name="address">The address.</param>
        /// <returns>
        /// Whether the address is globally routed; loopback, private and link-local peers share a network by design, for example
        /// on a LAN, and cannot be minted by a remote attacker.
        /// </returns>
        public static bool IsDiversityLimited(IPAddress address)
        {
            return Classify(address) == Scope.Global;
        }

        /// <summary>Checks whether two addresses belong to the same operator network.</summary>
        /// <param name="left">The first address.</param>
        /// <param name="right">The second address.</param>
        /// <returns>
        /// Whether the addresses share an IPv4 /24 or IPv6 /32 prefix; loopback addresses compare exactly so that
        /// distinct loopback hosts can model distinct networks.
        /// </returns>
        public static bool SameNetwork(IPAddress left, IPAddress right)
        {
            if (left.IsIPv4MappedToIPv6)
            {
                left = left.MapToIPv4();
            }
            if (right.IsIPv4MappedToIPv6)
            {
                right = right.MapToIPv4();
            }
            if (left.AddressFamily != right.AddressFamily)
            {
                return false;
            }
            if (IPAddress.IsLoopback(left) || IPAddress.IsLoopback(right))
            {
                return left.Equals(right);
            }
            var a = left.GetAddressBytes();
            var b = right.GetAddressBytes();
            var prefix = PrefixBytes(left.AddressFamily);
            return a.AsSpan(0, prefix).SequenceEqual(b.AsSpan(0, prefix));
        }

        /// <summary>Gets the length of the operator-network prefix of an address family.</summary>
        /// <param name="family">The address family.</param>
        /// <returns>
        /// Three bytes (/24) for IPv4, and four bytes (/32) for IPv6, because a single IPv6 allocation commonly spans a /32 and
        /// would otherwise provide tens of thousands of distinct /48 networks.
        /// </returns>
        private static int PrefixBytes(AddressFamily family)
        {
            return family == AddressFamily.InterNetwork ? 3 : 4;
        }
    }
}
