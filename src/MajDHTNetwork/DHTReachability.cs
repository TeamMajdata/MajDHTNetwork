#nullable enable

namespace MajDHTNetwork
{
    /// <summary>Describes how other nodes can reach a signed contact.</summary>
    public enum DHTReachability
    {
        /// <summary>Reachability has not been established; the observed endpoints are tried before hole punching.</summary>
        Unknown = 0,
        /// <summary>The node accepts unsolicited packets at its observed endpoint, verified by an independent dial-back or configured.</summary>
        Public = 1,
        /// <summary>The node is behind a NAT or firewall and is reached by hole punching through the Traversal nodes in its hints.</summary>
        Private = 2
    }
}
