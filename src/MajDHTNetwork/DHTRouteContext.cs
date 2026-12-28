using System;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>A snapshot of the local node state that informs route selection.</summary>
    public sealed class DHTRouteContext
    {
        /// <summary>Looks up the node's lifetime statistics for a peer, or null when statistics are unavailable.</summary>
        private readonly Func<string, DHTPeerStatistics?>? _statistics;

        /// <summary>Gets the transport the node prefers for outgoing requests.</summary>
        public DHTTransport PreferredTransport { get; }
        /// <summary>Gets whether the node may register with Traversal nodes and attempt hole punching.</summary>
        public bool NatTraversalEnabled { get; }

        /// <summary>Creates a routing state snapshot.</summary>
        /// <param name="preferredTransport">The preferred outgoing transport.</param>
        /// <param name="natTraversalEnabled">Whether hole punching is permitted.</param>
        /// <param name="statistics">An optional lookup of per-peer statistics, normally <see cref="MajDHTNode.GetPeerStatistics"/>.</param>
        /// <exception cref="ArgumentException">The transport is invalid.</exception>
        public DHTRouteContext(DHTTransport preferredTransport, bool natTraversalEnabled, Func<string, DHTPeerStatistics?>? statistics = null)
        {
            if (preferredTransport != DHTTransport.Tcp && preferredTransport != DHTTransport.Udp)
            {
                throw new ArgumentException("A TCP or UDP transport is required.", nameof(preferredTransport));
            }
            PreferredTransport = preferredTransport;
            NatTraversalEnabled = natTraversalEnabled;
            _statistics = statistics;
        }

        /// <summary>Gets the statistics the node collected for a peer during its lifetime.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <returns>The peer and per-route statistics, or null when the peer was never contacted directly.</returns>
        public DHTPeerStatistics? GetPeerStatistics(string nodeId)
        {
            return nodeId == null || _statistics == null ? null : _statistics(nodeId);
        }

        /// <summary>Gets a peer's packet loss rate over all routes.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <returns>The loss rate from zero to one, or zero when the peer was never contacted directly.</returns>
        public double PacketLossRate(string nodeId)
        {
            return GetPeerStatistics(nodeId)?.PacketLossRate ?? 0;
        }

        /// <summary>Gets the packet loss rate of one direct route to a peer.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <param name="route">The direct route.</param>
        /// <returns>The loss rate from zero to one, or zero when the route was never used.</returns>
        public double PacketLossRate(string nodeId, DHTDirectRoute route)
        {
            return route == null ? 0 : GetPeerStatistics(nodeId)?.GetRoute(route.NetworkEndpoint, route.Transport)?.PacketLossRate ?? 0;
        }

        /// <summary>Gets the transport tried after the preferred transport.</summary>
        public DHTTransport AlternateTransport => PreferredTransport == DHTTransport.Tcp ? DHTTransport.Udp : DHTTransport.Tcp;
    }
}
