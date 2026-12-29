using System;
using System.Collections.Generic;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Decides which peer of a swarm to request which block from. This node itself comes first, then the peers with the lowest
    /// packet loss, the fewest requests in flight and the fewest failures, in turn among equals; the peer's rarest missing
    /// block is requested.
    /// </summary>
    /// <remarks>Instances are not synchronized.</remarks>
    internal sealed class SwarmScheduler
    {
        /// <summary>The most peers one download deals with at the same time.</summary>
        internal const int MaxPeers = SwarmIndex.MaxPeersPerSwarm;
        /// <summary>
        /// The number of peers up to which peers are admitted that no lookup returned: those that contacted this node and those
        /// that other peers introduced.
        /// </summary>
        internal const int MaxPeersWithVisitors = MaxPeers / 2;
        /// <summary>The most introduced peers from one globally routed network at the same time.</summary>
        internal const int MaxIntroducedPerNetwork = SwarmIndex.MaxPeersPerNetwork;
        /// <summary>The number of introduced peers that failed after which a download accepts no further introductions.</summary>
        internal const int MaxFailedIntroductions = 256;
        /// <summary>The number of refused blocks after which a peer is dropped.</summary>
        internal const int MaxFailures = 3;
        /// <summary>The choice of blocks.</summary>
        private readonly BlockPicker _picker;
        /// <summary>The most requests in flight.</summary>
        private readonly int _limit;
        /// <summary>The most requests in flight to one peer.</summary>
        private readonly int _perPeerLimit;
        /// <summary>Gets the packet loss rate of a peer by its node identifier.</summary>
        private readonly Func<string, double> _lossRate;
        /// <summary>The peers in the order to try them, with the loss rates that led to it.</summary>
        private readonly List<(SwarmPeer Peer, double LossRate)> _ranking = new List<(SwarmPeer Peer, double LossRate)>();
        /// <summary>The peers by node identifier.</summary>
        private readonly Dictionary<string, SwarmPeer> _peers = new Dictionary<string, SwarmPeer>(StringComparer.Ordinal);
        /// <summary>The node identifiers of peers that sent false data.</summary>
        private readonly HashSet<string> _banned = new HashSet<string>(StringComparer.Ordinal);
        /// <summary>The node identifiers of introduced peers that failed, which are not accepted from introductions again.</summary>
        private readonly HashSet<string> _failedIntroductions = new HashSet<string>(StringComparer.Ordinal);
        /// <summary>The number of requests in flight, including those to dropped peers.</summary>
        private int _inFlight;
        /// <summary>The last turn given to a peer.</summary>
        private long _turns;

        /// <summary>Gets the peers.</summary>
        internal IReadOnlyCollection<SwarmPeer> Peers => _peers.Values;
        /// <summary>Gets the number of blocks that did not arrive yet.</summary>
        internal int MissingCount => _picker.MissingCount;

        /// <summary>Creates a scheduler without peers.</summary>
        /// <param name="finished">The blocks that need no download.</param>
        /// <param name="options">The validated limits of requests in flight.</param>
        /// <param name="lossRate">Gets the packet loss rate of a peer by its node identifier.</param>
        internal SwarmScheduler(Bitfield finished, DHTNodeOptions options, Func<string, double> lossRate)
        {
            _picker = new BlockPicker(finished);
            _limit = options.MaxConcurrentBlockRequests;
            _perPeerLimit = options.MaxBlockRequestsPerPeer;
            _lossRate = lossRate;
        }

        /// <summary>
        /// Adds a peer whose blocks are unknown, unless it is known or banned or there is no room. It takes the place of an
        /// introduction of the same node that is still unproven, because that one may name false endpoints.
        /// </summary>
        /// <param name="peer">The peer.</param>
        /// <param name="limit">The number of peers up to which there is room.</param>
        /// <returns>The added peer, or null.</returns>
        internal SwarmPeer? Add(DHTPeer peer, int limit = MaxPeers)
        {
            var isKnown = _peers.TryGetValue(peer.NodeId, out var known);
            var isReplacement = isKnown && known.IsUnproven;
            var hasRoom = isReplacement || (!isKnown && _peers.Count < limit);
            if (!hasRoom || _banned.Contains(peer.NodeId))
            {
                return null;
            }
            var added = new SwarmPeer(peer, isLocal: false) { Turn = ++_turns };
            _peers[peer.NodeId] = added;
            return added;
        }

        /// <summary>Finds a peer of the download.</summary>
        /// <param name="nodeId">The node identifier.</param>
        /// <returns>The peer, or null when it does not take part or was dropped.</returns>
        internal SwarmPeer? Find(string nodeId)
        {
            return _peers.TryGetValue(nodeId, out var peer) ? peer : null;
        }

        /// <summary>Checks whether a node may join the download but does not take part.</summary>
        /// <param name="nodeId">The node identifier.</param>
        /// <returns>Whether the node is neither a peer of the download nor banned.</returns>
        internal bool IsMissing(string nodeId)
        {
            return !_peers.ContainsKey(nodeId) && !_banned.Contains(nodeId);
        }

        /// <summary>Checks whether a peer that another peer named may be added.</summary>
        /// <param name="peer">The peer.</param>
        /// <returns>
        /// Whether the peer is unknown, neither banned nor an introduction that failed before, and there is room for it and its
        /// networks.
        /// </returns>
        internal bool CanIntroduce(DHTPeer peer)
        {
            var hasFailed = _banned.Contains(peer.NodeId) || _failedIntroductions.Contains(peer.NodeId);
            var hasRoom = _peers.Count < MaxPeersWithVisitors && _failedIntroductions.Count < MaxFailedIntroductions;
            return !hasFailed && hasRoom && !_peers.ContainsKey(peer.NodeId) && HasNetworkRoom(peer);
        }

        /// <summary>
        /// Adds a peer that another peer named, if <see cref="CanIntroduce"/> allows it. Otherwise the other peer is at most noted
        /// as one more introducer.
        /// </summary>
        /// <param name="peer">The peer at the endpoints the other one claims.</param>
        /// <param name="introducerId">The node identifier of the other peer.</param>
        /// <returns>The added peer, or null.</returns>
        internal SwarmPeer? Introduce(DHTPeer peer, string introducerId)
        {
            AddIntroducer(peer.NodeId, introducerId);
            if (!CanIntroduce(peer))
            {
                return null;
            }
            var added = new SwarmPeer(peer, isLocal: false, isIntroduced: true) { Turn = ++_turns };
            added.Introducers.Add(introducerId);
            _peers.Add(peer.NodeId, added);
            return added;
        }

        /// <summary>Notes that one more peer named a peer that was introduced and is still unproven; others need no introducer.</summary>
        /// <param name="nodeId">The node identifier of the named peer.</param>
        /// <param name="introducerId">The node identifier of the peer that named it.</param>
        internal void AddIntroducer(string nodeId, string introducerId)
        {
            var peer = Find(nodeId);
            if (peer != null && peer.IsUnproven)
            {
                peer.Introducers.Add(introducerId);
            }
        }

        /// <summary>
        /// Takes back the introduction of a peer. This only removes a peer that never answered, is not being asked and has no
        /// other introducer, because the claim that somebody departed is as unreliable as an introduction. It does not count as a
        /// failure, so the peer may be introduced again.
        /// </summary>
        /// <param name="nodeId">The node identifier of the peer that is said to have departed.</param>
        /// <param name="introducerId">The node identifier of the peer that says so.</param>
        internal void Retract(string nodeId, string introducerId)
        {
            var peer = Find(nodeId);
            var isLastIntroducer = peer != null && peer.Introducers.Remove(introducerId) && peer.Introducers.Count == 0;
            if (isLastIntroducer && peer!.IsUnproven && !peer.IsBeingAsked)
            {
                _peers.Remove(nodeId);
            }
        }

        /// <summary>Adds this node as the source of the blocks it already stores.</summary>
        /// <param name="self">This node.</param>
        /// <param name="blocks">The blocks in the content store.</param>
        internal void AddLocal(DHTPeer self, Bitfield blocks)
        {
            var local = new SwarmPeer(self, isLocal: true);
            _peers.Add(self.NodeId, local);
            SetBlocks(local, blocks);
        }

        /// <summary>Replaces what is known about the blocks of a peer.</summary>
        /// <param name="peer">The peer, which is ignored if it was dropped meanwhile.</param>
        /// <param name="blocks">The blocks it has now.</param>
        internal void SetBlocks(SwarmPeer peer, Bitfield blocks)
        {
            if (IsKnown(peer))
            {
                _picker.Recount(peer.Blocks, blocks);
                peer.Blocks = blocks;
            }
        }

        /// <summary>Drops a peer, which may be added again when it is found again, but not when it is introduced again.</summary>
        /// <param name="peer">The peer.</param>
        internal void Drop(SwarmPeer peer)
        {
            if (IsKnown(peer))
            {
                _picker.Recount(peer.Blocks, null);
                _peers.Remove(peer.NodeId);
                if (peer.IsIntroduced)
                {
                    _failedIntroductions.Add(peer.NodeId);
                }
            }
        }

        /// <summary>Drops a peer that sent false data for good.</summary>
        /// <param name="peer">The peer.</param>
        internal void Ban(SwarmPeer peer)
        {
            _banned.Add(peer.NodeId);
            Drop(peer);
        }

        /// <summary>Chooses the next block to request and its peer, and counts the request as in flight.</summary>
        /// <returns>The lease, or null when no further request is useful or allowed now.</returns>
        internal BlockLease? TryLease()
        {
            if (_inFlight >= _limit)
            {
                return null;
            }
            _ranking.Clear();
            foreach (var peer in _peers.Values)
            {
                if (peer.Blocks != null && peer.InFlight < _perPeerLimit)
                {
                    _ranking.Add((peer, peer.IsLocal ? 0 : _lossRate(peer.NodeId)));
                }
            }
            _ranking.Sort(Compare);
            foreach (var (peer, _) in _ranking)
            {
                var index = _picker.Pick(peer.NodeId, peer.Blocks!);
                if (index != null)
                {
                    peer.InFlight++;
                    peer.Turn = ++_turns;
                    _inFlight++;
                    return new BlockLease(index.Value, peer);
                }
            }
            return null;
        }

        /// <summary>Ends a request that delivered a verified block.</summary>
        /// <param name="lease">The lease.</param>
        /// <returns>Whether the block was still missing; false for the slower one of two requests.</returns>
        internal bool Finish(BlockLease lease)
        {
            EndRequest(lease);
            return _picker.Finish(lease.Index, lease.Peer.NodeId);
        }

        /// <summary>Ends a request that never reached its peer, about which it therefore says nothing.</summary>
        /// <param name="lease">The lease.</param>
        internal void Return(BlockLease lease)
        {
            EndRequest(lease);
            _picker.Release(lease.Index, lease.Peer.NodeId);
        }

        /// <summary>
        /// Ends a request for a block that its peer turned out not to have. A remote peer is dropped after
        /// <see cref="MaxFailures"/> such failures.
        /// </summary>
        /// <param name="lease">The lease.</param>
        internal void Refuse(BlockLease lease)
        {
            Return(lease);
            var peer = lease.Peer;
            if (!IsKnown(peer))
            {
                return;
            }
            peer.Failures++;
            if (!peer.IsLocal && peer.Failures >= MaxFailures)
            {
                Drop(peer);
                return;
            }
            var remaining = peer.Blocks!.Clone();
            remaining.Set(lease.Index, false);
            SetBlocks(peer, remaining);
        }

        /// <summary>Compares two peers by the order in which to request blocks from them.</summary>
        /// <param name="first">One peer and its loss rate.</param>
        /// <param name="second">Another peer and its loss rate.</param>
        /// <returns>A negative number when the first one comes first, a positive one otherwise.</returns>
        private static int Compare((SwarmPeer Peer, double LossRate) first, (SwarmPeer Peer, double LossRate) second)
        {
            var byLocality = second.Peer.IsLocal.CompareTo(first.Peer.IsLocal);
            if (byLocality != 0)
            {
                return byLocality;
            }
            var byLoss = first.LossRate.CompareTo(second.LossRate);
            if (byLoss != 0)
            {
                return byLoss;
            }
            var byLoad = first.Peer.InFlight.CompareTo(second.Peer.InFlight);
            if (byLoad != 0)
            {
                return byLoad;
            }
            var byFailures = first.Peer.Failures.CompareTo(second.Peer.Failures);
            return byFailures != 0 ? byFailures : first.Peer.Turn.CompareTo(second.Peer.Turn);
        }

        /// <summary>
        /// Checks whether another introduced peer may use the networks of its claimed endpoints, so that nobody can direct many
        /// requests of this node at one network.
        /// </summary>
        /// <param name="peer">The peer.</param>
        /// <returns>Whether every globally routed network stays within <see cref="MaxIntroducedPerNetwork"/>.</returns>
        private bool HasNetworkRoom(DHTPeer peer)
        {
            foreach (var endpoint in peer.Endpoints)
            {
                var address = endpoint.NetworkAddress;
                if (NetworkScope.IsDiversityLimited(address) && CountIntroduced(address) >= MaxIntroducedPerNetwork)
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Counts the introduced peers with an endpoint in the network of an address.</summary>
        /// <param name="address">The address.</param>
        /// <returns>The count.</returns>
        private int CountIntroduced(IPAddress address)
        {
            var count = 0;
            foreach (var peer in _peers.Values)
            {
                var isInNetwork = false;
                foreach (var endpoint in peer.Peer.Endpoints)
                {
                    isInNetwork |= NetworkScope.SameNetwork(endpoint.NetworkAddress, address);
                }
                if (peer.IsIntroduced && isInNetwork)
                {
                    count++;
                }
            }
            return count;
        }

        /// <summary>Checks whether a peer was not dropped, nor replaced by a later contact with the same node.</summary>
        /// <param name="peer">The peer.</param>
        /// <returns>Whether the peer still takes part.</returns>
        private bool IsKnown(SwarmPeer peer)
        {
            return _peers.TryGetValue(peer.NodeId, out var current) && ReferenceEquals(current, peer);
        }

        /// <summary>Frees the slots of a request.</summary>
        /// <param name="lease">The lease.</param>
        private void EndRequest(BlockLease lease)
        {
            lease.Peer.InFlight--;
            _inFlight--;
        }
    }
}
