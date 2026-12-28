using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork
{
    public sealed partial class MajDHTNode
    {
        /// <summary>Gets a snapshot of the statistics of every peer contacted during this node's lifetime.</summary>
        public IReadOnlyList<DHTPeerStatistics> PeerStatistics => _statistics.PeerStatistics;

        /// <summary>Gets the statistics collected for one peer during this node's lifetime, including its per-route breakdown.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <returns>The snapshot, or null when no transmission to the peer was recorded.</returns>
        public DHTPeerStatistics? GetPeerStatistics(string nodeId)
        {
            return _statistics.GetPeerStatistics(nodeId);
        }
    }
}
