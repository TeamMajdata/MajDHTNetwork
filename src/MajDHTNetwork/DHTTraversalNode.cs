using System;
using System.Collections.Generic;
using System.IO;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>
    /// Names a node that can introduce two other nodes for hole punching: its identity and the endpoints at which a node that
    /// is registered with it reached it. Every node accepts registrations, so any node may be named. The name carries no
    /// proof; whoever uses it asks the endpoints for the signed contact of exactly this identity first.
    /// </summary>
    public sealed class DHTTraversalNode
    {
        /// <summary>The maximum number of endpoints named for one node, which leaves room for one per address family.</summary>
        public const int MaxEndpoints = 2;
        /// <summary>The endpoints with distinct addresses.</summary>
        private readonly DHTEndpoint[] _endpoints;

        /// <summary>Gets the node fingerprint.</summary>
        public string NodeId { get; }
        /// <summary>Gets the endpoints at which the node was reached, most recently used last; at most one per address.</summary>
        public IReadOnlyList<DHTEndpoint> Endpoints => _endpoints;

        /// <summary>Names a node at its endpoints.</summary>
        /// <param name="nodeId">The node fingerprint: 64 lowercase hexadecimal digits.</param>
        /// <param name="endpoints">One or two endpoints with distinct addresses; the list is copied.</param>
        /// <exception cref="ArgumentNullException">The list is null.</exception>
        /// <exception cref="ArgumentException">The identifier is malformed, or the list is empty, too long, has a null entry or repeats an address.</exception>
        public DHTTraversalNode(string nodeId, IReadOnlyList<DHTEndpoint> endpoints)
        {
            if (!Crypto.IsHash(nodeId))
            {
                throw new ArgumentException("A node identifier has 64 lowercase hexadecimal digits.", nameof(nodeId));
            }
            if (endpoints == null)
            {
                throw new ArgumentNullException(nameof(endpoints));
            }
            if (endpoints.Count < 1 || endpoints.Count > MaxEndpoints)
            {
                throw new ArgumentException("A Traversal node is named at one or two endpoints.", nameof(endpoints));
            }
            _endpoints = new DHTEndpoint[endpoints.Count];
            for (var index = 0; index < _endpoints.Length; index++)
            {
                _endpoints[index] = endpoints[index] ?? throw new ArgumentException("An endpoint is null.", nameof(endpoints));
            }
            if (_endpoints.Length == 2 && _endpoints[0].NetworkAddress.Equals(_endpoints[1].NetworkAddress))
            {
                throw new ArgumentException("The endpoints must have distinct addresses.", nameof(endpoints));
            }
            NodeId = nodeId;
        }

        /// <summary>Names a known peer at the endpoints observed most recently for it.</summary>
        /// <param name="peer">The peer.</param>
        /// <returns>The named node, or null when the peer has no observed endpoint.</returns>
        /// <exception cref="ArgumentNullException">The peer is null.</exception>
        public static DHTTraversalNode? FromPeer(DHTPeer peer)
        {
            if (peer == null)
            {
                throw new ArgumentNullException(nameof(peer));
            }
            if (peer.Endpoints.Count == 0)
            {
                return null;
            }
            var endpoints = new List<DHTEndpoint>(MaxEndpoints);
            for (var index = Math.Max(0, peer.Endpoints.Count - MaxEndpoints); index < peer.Endpoints.Count; index++)
            {
                endpoints.Add(peer.Endpoints[index]);
            }
            return new DHTTraversalNode(peer.NodeId, endpoints);
        }

        /// <summary>Checks whether another value names the same node at the same endpoints in the same order.</summary>
        /// <param name="other">The other value.</param>
        /// <returns>Whether both are equal.</returns>
        public bool IsSame(DHTTraversalNode other)
        {
            if (other == null || other.NodeId != NodeId || other._endpoints.Length != _endpoints.Length)
            {
                return false;
            }
            for (var index = 0; index < _endpoints.Length; index++)
            {
                if (!_endpoints[index].Equals(other._endpoints[index]))
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Writes the canonical encoding: the raw node digest, the endpoint count and that many endpoints.</summary>
        /// <param name="writer">The destination encoder.</param>
        public void Write(Wire writer)
        {
            Span<byte> digest = stackalloc byte[Crypto.DigestLength];
            Crypto.ParseHash(NodeId, digest);
            writer.Put(digest);
            writer.PutLong(_endpoints.Length);
            foreach (var endpoint in _endpoints)
            {
                endpoint.Write(writer);
            }
        }

        /// <summary>Reads one value written by <see cref="Write"/>.</summary>
        /// <param name="reader">The source decoder.</param>
        /// <returns>The named node.</returns>
        /// <exception cref="InvalidDataException">The digest, count or an endpoint is invalid, or addresses repeat.</exception>
        public static DHTTraversalNode Read(Wire reader)
        {
            var digest = reader.Bytes(Crypto.DigestLength);
            var count = reader.Long();
            if (digest.Length != Crypto.DigestLength || count < 1 || count > MaxEndpoints)
            {
                throw new InvalidDataException("Invalid Traversal node.");
            }
            var endpoints = new DHTEndpoint[count];
            for (var index = 0; index < endpoints.Length; index++)
            {
                endpoints[index] = DHTEndpoint.Read(reader);
            }
            try
            {
                return new DHTTraversalNode(Crypto.Hex(digest.Span), endpoints);
            }
            catch (ArgumentException exception)
            {
                throw new InvalidDataException("Invalid Traversal node.", exception);
            }
        }
    }
}
