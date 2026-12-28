#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>One block requested from one peer of a swarm.</summary>
    internal readonly struct BlockLease
    {
        /// <summary>Gets the block index.</summary>
        internal int Index { get; }
        /// <summary>Gets the peer.</summary>
        internal SwarmPeer Peer { get; }

        /// <summary>Creates a lease.</summary>
        /// <param name="index">The block index.</param>
        /// <param name="peer">The peer.</param>
        internal BlockLease(int index, SwarmPeer peer)
        {
            Index = index;
            Peer = peer;
        }
    }
}
