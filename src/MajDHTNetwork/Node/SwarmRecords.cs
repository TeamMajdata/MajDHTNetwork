#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>The peers this node knows for each infohash, by how it learned about them.</summary>
    internal sealed class SwarmRecords
    {
        /// <summary>Gets the peers that announced content to this node, which lookups return.</summary>
        internal SwarmIndex Announced { get; }
        /// <summary>Gets the peers this node recently exchanged Have messages with, which it names to other peers of the swarm.</summary>
        internal RecentSwarmPeers Recent { get; }

        /// <summary>Creates empty records.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        internal SwarmRecords(NodeContext context)
        {
            Announced = new SwarmIndex(context, SwarmIndex.AnnouncementLifetime);
            Recent = new RecentSwarmPeers(context, RecentSwarmPeers.ContactLifetime);
        }

        /// <summary>Forgets a peer that no longer serves content.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="nodeId">The node identifier of the authenticated peer.</param>
        internal void Remove(string infoHash, string nodeId)
        {
            Announced.Remove(infoHash, nodeId);
            Recent.Remove(infoHash, nodeId);
        }

        /// <summary>Removes lapsed peers.</summary>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void PruneLocked()
        {
            Announced.PruneLocked();
            Recent.PruneLocked();
        }
    }
}
