using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds the peers that announced content to this node, for infohashes near its own identifier, within fixed quotas.</summary>
    internal sealed class SwarmIndex
    {
        /// <summary>The maximum peers held for one infohash.</summary>
        internal const int MaxPeersPerSwarm = 64;
        /// <summary>The maximum peers held for one infohash from one globally routed network.</summary>
        internal const int MaxPeersPerNetwork = 3;
        /// <summary>Gets how long an announcement counts unless it is repeated.</summary>
        internal static TimeSpan AnnouncementLifetime { get; } = TimeSpan.FromHours(1);
        /// <summary>
        /// The shortest interval between two opportunistic prunes, in <see cref="Stopwatch"/> ticks. A prune walks every claim,
        /// so pruning on every announcement would be quadratic; postponing the walk is safe because every reader checks expiry
        /// itself and the quota check prunes before refusing.
        /// </summary>
        private static readonly long s_pruneInterval = Stopwatch.Frequency;
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>How long an announcement counts, in <see cref="Stopwatch"/> ticks.</summary>
        private readonly long _lifetime;
        /// <summary>The claims by infohash and node identifier; no swarm in it is empty.</summary>
        private readonly Dictionary<string, Dictionary<string, SwarmClaim>> _swarms = new Dictionary<string, Dictionary<string, SwarmClaim>>(StringComparer.Ordinal);
        /// <summary>The <see cref="Stopwatch"/> timestamp of the last prune.</summary>
        private long _lastPrune = Stopwatch.GetTimestamp();

        /// <summary>Creates an empty index.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="lifetime">How long an announcement counts unless it is repeated.</param>
        internal SwarmIndex(NodeContext context, TimeSpan lifetime)
        {
            _context = context;
            _lifetime = (long)(lifetime.TotalSeconds * Stopwatch.Frequency);
        }

        /// <summary>Records or renews the claim of a peer like <see cref="TryAnnounce"/>, but fails when there is no room.</summary>
        /// <param name="infoHash">The announced infohash.</param>
        /// <param name="peer">The authenticated announcing peer at its observed endpoint.</param>
        /// <param name="address">The observed source address of the announcement.</param>
        /// <exception cref="IOException">The index, the swarm or the peer's network share of the swarm is full.</exception>
        internal void Announce(string infoHash, DHTPeer peer, IPAddress address)
        {
            if (!TryAnnounce(infoHash, peer, address))
            {
                throw new IOException("The swarm index has no room for the peer.");
            }
        }

        /// <summary>
        /// Records or renews the claim of a peer. A repeated claim keeps the newest contact and the union of observed endpoints.
        /// </summary>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="peer">The authenticated peer at its observed endpoints.</param>
        /// <param name="address">The address the peer was observed at.</param>
        /// <returns>Whether the index, the swarm and the peer's network share of the swarm had room for the claim.</returns>
        internal bool TryAnnounce(string infoHash, DHTPeer peer, IPAddress address)
        {
            lock (_context.Gate)
            {
                if (Stopwatch.GetTimestamp() - _lastPrune >= s_pruneInterval)
                {
                    PruneLocked();
                }
                if (!_swarms.TryGetValue(infoHash, out var swarm))
                {
                    if (_swarms.Count >= _context.Options.MaxSwarms)
                    {
                        PruneLocked();
                        if (_swarms.Count >= _context.Options.MaxSwarms)
                        {
                            return false;
                        }
                    }
                    swarm = new Dictionary<string, SwarmClaim>(StringComparer.Ordinal);
                }
                RemoveExpired(swarm);
                if (swarm.TryGetValue(peer.NodeId, out var known))
                {
                    peer = Merge(known.Peer, peer);
                }
                else if (swarm.Count >= MaxPeersPerSwarm || !HasNetworkRoom(swarm.Values, address))
                {
                    return false;
                }
                swarm[peer.NodeId] = new SwarmClaim(peer, address, Stopwatch.GetTimestamp() + _lifetime);
                _swarms[infoHash] = swarm;
                return true;
            }
        }

        /// <summary>Forgets the claim of a peer.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="nodeId">The node identifier of the peer.</param>
        /// <returns>Whether the index held a claim of the peer.</returns>
        internal bool Remove(string infoHash, string nodeId)
        {
            lock (_context.Gate)
            {
                var isKnown = _swarms.TryGetValue(infoHash, out var swarm) && swarm.Remove(nodeId);
                if (isKnown && swarm!.Count == 0)
                {
                    _swarms.Remove(infoHash);
                }
                return isKnown;
            }
        }

        /// <summary>Selects live peers of a swarm at random, so that every answer names different peers of a large swarm.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="count">The maximum number of peers.</param>
        /// <returns>The selected peers at the endpoints observed for them; empty for an unknown infohash.</returns>
        internal List<DHTPeer> Peers(string infoHash, int count)
        {
            var result = new List<DHTPeer>();
            lock (_context.Gate)
            {
                if (_swarms.TryGetValue(infoHash, out var swarm))
                {
                    foreach (var claim in swarm.Values)
                    {
                        if (!claim.IsExpired)
                        {
                            result.Add(claim.Peer);
                        }
                    }
                }
            }
            Crypto.Shuffle(result);
            if (result.Count > count)
            {
                result.RemoveRange(count, result.Count - count);
            }
            return result;
        }

        /// <summary>Removes lapsed claims and the swarms left without any.</summary>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void PruneLocked()
        {
            _lastPrune = Stopwatch.GetTimestamp();
            var empty = new List<string>();
            foreach (var entry in _swarms)
            {
                RemoveExpired(entry.Value);
                if (entry.Value.Count == 0)
                {
                    empty.Add(entry.Key);
                }
            }
            foreach (var infoHash in empty)
            {
                _swarms.Remove(infoHash);
            }
        }

        /// <summary>Checks whether a swarm may hold another peer from the network of an address.</summary>
        /// <param name="claims">The claims of one swarm.</param>
        /// <param name="address">The announcement's source address.</param>
        /// <returns>Whether the claim stays within <see cref="MaxPeersPerNetwork"/>, which applies to globally routed networks only.</returns>
        internal static bool HasNetworkRoom(IEnumerable<SwarmClaim> claims, IPAddress address)
        {
            if (!NetworkScope.IsDiversityLimited(address))
            {
                return true;
            }
            var count = 0;
            foreach (var claim in claims)
            {
                if (NetworkScope.SameNetwork(claim.Address, address))
                {
                    count++;
                }
            }
            return count < MaxPeersPerNetwork;
        }

        /// <summary>Removes the lapsed claims of one swarm.</summary>
        /// <param name="swarm">The claims by node identifier.</param>
        private static void RemoveExpired(Dictionary<string, SwarmClaim> swarm)
        {
            var expired = new List<string>();
            foreach (var entry in swarm)
            {
                if (entry.Value.IsExpired)
                {
                    expired.Add(entry.Key);
                }
            }
            foreach (var nodeId in expired)
            {
                swarm.Remove(nodeId);
            }
        }

        /// <summary>Combines a repeated announcement with the known peer.</summary>
        /// <param name="known">The peer as known so far.</param>
        /// <param name="announced">The peer as it announced now.</param>
        /// <returns>The newest contact with the union of observed endpoints.</returns>
        private static DHTPeer Merge(DHTPeer known, DHTPeer announced)
        {
            var contact = announced.Sequence >= known.Sequence ? announced.Contact : known.Contact;
            IReadOnlyList<DHTEndpoint> endpoints = known.Endpoints;
            foreach (var endpoint in announced.Endpoints)
            {
                endpoints = DHTPeer.Merge(endpoints, endpoint);
            }
            return new DHTPeer(contact, endpoints);
        }
    }
}
