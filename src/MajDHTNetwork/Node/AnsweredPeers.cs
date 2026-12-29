using System;
using System.Collections.Generic;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Remembers where the peers that answered a download last did so, for the state from which the download can be resumed.
    /// Thread-safe.
    /// </summary>
    internal sealed class AnsweredPeers
    {
        /// <summary>The maximum number of endpoints.</summary>
        internal const int MaxEndpoints = 16;
        /// <summary>Protects the entries.</summary>
        private readonly object _gate = new object();
        /// <summary>
        /// The endpoints, the latest answer first, with the node identifiers of the peers, or null for a peer of an earlier
        /// download that did not answer this one.
        /// </summary>
        private readonly List<(string? NodeId, DHTEndpoint Endpoint)> _peers = new List<(string? NodeId, DHTEndpoint Endpoint)>();

        /// <summary>Creates a record.</summary>
        /// <param name="earlier">The endpoints in the state from which the download was resumed, the latest answer first.</param>
        internal AnsweredPeers(IReadOnlyList<DHTEndpoint> earlier)
        {
            foreach (var endpoint in earlier)
            {
                _peers.Add((null, endpoint));
            }
        }

        /// <summary>Records an answer, in place of an earlier one of the same peer or from the same endpoint.</summary>
        /// <param name="nodeId">The node identifier of the peer.</param>
        /// <param name="endpoint">The endpoint that answered.</param>
        internal void Record(string nodeId, DHTEndpoint endpoint)
        {
            lock (_gate)
            {
                _peers.RemoveAll(peer => peer.NodeId == nodeId || peer.Endpoint.Equals(endpoint));
                if (_peers.Count == MaxEndpoints)
                {
                    _peers.RemoveAt(MaxEndpoints - 1);
                }
                _peers.Insert(0, (nodeId, endpoint));
            }
        }

        /// <summary>Forgets a peer that sent false data.</summary>
        /// <param name="banned">The peer at the endpoints where the download reached it.</param>
        internal void Remove(DHTPeer banned)
        {
            lock (_gate)
            {
                foreach (var endpoint in banned.Endpoints)
                {
                    _peers.RemoveAll(peer => peer.Endpoint.Equals(endpoint));
                }
                _peers.RemoveAll(peer => peer.NodeId == banned.NodeId);
            }
        }

        /// <summary>Lists the endpoints.</summary>
        /// <returns>A copy, the latest answer first.</returns>
        internal List<DHTEndpoint> Endpoints()
        {
            lock (_gate)
            {
                return _peers.ConvertAll(peer => peer.Endpoint);
            }
        }
    }
}
