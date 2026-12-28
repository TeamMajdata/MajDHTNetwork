#nullable enable

namespace MajDHTNetwork
{
    /// <summary>Describes how other nodes can reach a signed contact.</summary>
    public enum DHTReachability
    {
        /// <summary>Reachability has not been established; the observed endpoints are tried before the hinted forwarders.</summary>
        Unknown = 0,
        /// <summary>The node accepts unsolicited packets at its observed endpoint, verified by an independent dial-back or configured.</summary>
        Public = 1,
        /// <summary>The node is behind a NAT or firewall and is reached through the forwarders in its hints.</summary>
        Private = 2
    }
}
