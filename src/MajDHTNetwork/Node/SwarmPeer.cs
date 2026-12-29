using System;
using System.Collections.Generic;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>What one download knows about one peer of its swarm; guarded by the lock of the download.</summary>
    internal sealed class SwarmPeer
    {
        /// <summary>Gets the peer.</summary>
        internal DHTPeer Peer { get; }
        /// <summary>Gets the peer's node identifier.</summary>
        internal string NodeId => Peer.NodeId;
        /// <summary>Gets whether the peer is this node, which reads its blocks from the content store.</summary>
        internal bool IsLocal { get; }
        /// <summary>Gets whether only another peer of the swarm named this one, at endpoints that may be false.</summary>
        internal bool IsIntroduced { get; }
        /// <summary>
        /// Gets the node identifiers of the peers that named this one and did not take it back since; empty unless it is introduced.
        /// </summary>
        internal HashSet<string> Introducers { get; } = new HashSet<string>(StringComparer.Ordinal);
        /// <summary>Gets whether the peer is merely introduced and has not answered yet.</summary>
        internal bool IsUnproven => IsIntroduced && Blocks == null;
        /// <summary>Gets whether the peer claims to have every block.</summary>
        internal bool IsComplete => Blocks != null && Blocks.IsComplete;
        /// <summary>Gets or sets the blocks the peer has, or null until it told; changed only by <see cref="SwarmScheduler"/>.</summary>
        internal Bitfield? Blocks { get; set; }
        /// <summary>Gets or sets the number of block requests in flight.</summary>
        internal int InFlight { get; set; }
        /// <summary>Gets or sets the number of blocks the peer refused.</summary>
        internal int Failures { get; set; }
        /// <summary>Gets or sets when the peer last had its turn; among equally good peers the one waiting longest is next.</summary>
        internal long Turn { get; set; }
        /// <summary>Gets or sets whether a question for the peer's blocks is in flight.</summary>
        internal bool IsBeingAsked { get; set; }
        /// <summary>Gets or sets the time of the download at which to ask the peer for its blocks again.</summary>
        internal TimeSpan NextQuestion { get; set; }
        /// <summary>Gets or sets the time of the download at which to ask the peer for other peers of the swarm again.</summary>
        internal TimeSpan NextExchange { get; set; }
        /// <summary>
        /// Gets the time of the download at which to ask the peer anything again. The blocks of a complete peer do not change, so
        /// it is only asked for other peers.
        /// </summary>
        internal TimeSpan NextContact => IsComplete || NextExchange < NextQuestion ? NextExchange : NextQuestion;

        /// <summary>Creates a peer whose blocks are unknown.</summary>
        /// <param name="peer">The peer.</param>
        /// <param name="isLocal">Whether the peer is this node.</param>
        /// <param name="isIntroduced">Whether only another peer of the swarm named this one.</param>
        internal SwarmPeer(DHTPeer peer, bool isLocal, bool isIntroduced = false)
        {
            Peer = peer;
            IsLocal = isLocal;
            IsIntroduced = isIntroduced;
        }
    }
}
