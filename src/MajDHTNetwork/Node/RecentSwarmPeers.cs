using System;
using System.Collections.Generic;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Holds the peers this node recently exchanged Have messages with, in order to name them to other peers of the same swarm,
    /// and those of them that departed since. They are kept apart from the announced ones, so lookups never return them.
    /// </summary>
    internal sealed class RecentSwarmPeers
    {
        /// <summary>Gets how long a peer is named after the last exchange with it.</summary>
        internal static TimeSpan ContactLifetime { get; } = TimeSpan.FromMinutes(5);
        /// <summary>
        /// Gets the lease a contact must have left to be named. A receiver whose clock is slightly ahead would otherwise take an
        /// expired contact for false data and ban this node.
        /// </summary>
        internal static TimeSpan MinRemainingLease { get; } = TimeSpan.FromMinutes(5);
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The peers, within the same quotas as announced ones.</summary>
        private readonly SwarmIndex _index;
        /// <summary>The peers that departed, for as long as others may have heard of them; guarded by the state lock.</summary>
        private readonly DepartedPeers _departed;

        /// <summary>Creates an empty record.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="lifetime">How long a peer is named after the last exchange with it, and told to have departed after that.</param>
        internal RecentSwarmPeers(NodeContext context, TimeSpan lifetime)
        {
            _context = context;
            _departed = new DepartedPeers(lifetime, context.Options.MaxSwarms);
            _index = new SwarmIndex(context, lifetime);
        }

        /// <summary>
        /// Records a peer this node exchanged a Have message with, if the quotas leave room for it. It did not depart, or came
        /// back.
        /// </summary>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="peer">The authenticated peer at the endpoints proven by the exchange, of which there may be none.</param>
        /// <param name="address">The address the peer was reached at or sent from.</param>
        internal void Record(string infoHash, DHTPeer peer, IPAddress address)
        {
            lock (_context.Gate)
            {
                _departed.Remove(infoHash, peer.NodeId);
                _index.TryAnnounce(infoHash, peer, address);
            }
        }

        /// <summary>Selects random peers to name to another peer of a swarm, and lists those that departed.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="requesterId">The node identifier of the peer that asks, which is left out.</param>
        /// <returns>At most <see cref="PeerList.MaxPeers"/> peers that others can reach, and the departed ones, which are others.</returns>
        internal SwarmChanges Select(string infoHash, string requesterId)
        {
            List<DHTPeer> peers;
            List<string> departed;
            lock (_context.Gate)
            {
                peers = _index.Peers(infoHash, SwarmIndex.MaxPeersPerSwarm);
                departed = _departed.List(infoHash, requesterId, _context.Uptime);
            }
            peers.RemoveAll(peer => peer.NodeId == requesterId || !IsUseful(peer));
            if (peers.Count > PeerList.MaxPeers)
            {
                peers.RemoveRange(PeerList.MaxPeers, peers.Count - PeerList.MaxPeers);
            }
            return new SwarmChanges(peers, departed);
        }

        /// <summary>Lists the peers of a swarm that may be naming this node, because they exchanged a Have message with it.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <returns>The peers in random order; those only reached over a punched path have no endpoints.</returns>
        internal List<DHTPeer> Contacts(string infoHash)
        {
            return _index.Peers(infoHash, SwarmIndex.MaxPeersPerSwarm);
        }

        /// <summary>
        /// Stops naming a peer and tells others that it departed. A peer that was not named anyway is ignored, so strangers cannot
        /// fill the record.
        /// </summary>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="nodeId">The node identifier of the peer.</param>
        internal void Depart(string infoHash, string nodeId)
        {
            lock (_context.Gate)
            {
                if (_index.Remove(infoHash, nodeId))
                {
                    _departed.Add(infoHash, nodeId, _context.Uptime);
                }
            }
        }

        /// <summary>Removes lapsed peers.</summary>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void PruneLocked()
        {
            _index.PruneLocked();
            _departed.Prune(_context.Uptime);
        }

        /// <summary>
        /// Checks whether another node can use a peer. One that was only reached over a punched path has no endpoint that is valid
        /// for others, but they can punch a path themselves if its contact names a Traversal node.
        /// </summary>
        /// <param name="peer">The peer.</param>
        /// <returns>Whether the contact lasts long enough and leads somewhere.</returns>
        private static bool IsUseful(DHTPeer peer)
        {
            var isReachable = peer.Endpoints.Count != 0 || peer.Hints.Count != 0;
            return isReachable && peer.ExpiresAt - DateTimeOffset.UtcNow >= MinRemainingLease;
        }
    }
}
