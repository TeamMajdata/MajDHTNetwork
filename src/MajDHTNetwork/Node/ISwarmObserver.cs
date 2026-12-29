#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Learns which peers of a swarm contact this node while it downloads the content.</summary>
    internal interface ISwarmObserver
    {
        /// <summary>Takes note that a peer asked for the blocks of the content, so it takes part in the swarm too.</summary>
        /// <param name="peer">The peer at the endpoint observed for it.</param>
        void PeerVisited(DHTPeer peer);

        /// <summary>Takes note that a peer said it no longer serves the content.</summary>
        /// <param name="nodeId">The node identifier of the authenticated peer.</param>
        void PeerLeft(string nodeId);
    }
}
