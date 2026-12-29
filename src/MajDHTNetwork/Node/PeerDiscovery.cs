using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Joins the network and runs iterative lookups for nodes and swarm peers over disjoint paths.</summary>
    internal sealed class PeerDiscovery
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The requests for contacts of which only an endpoint is known.</summary>
        private readonly HelloClient _hello;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The peers that announced content to this node.</summary>
        private readonly SwarmIndex _swarms;
        /// <summary>The registrations with Traversal nodes.</summary>
        private readonly AssistantClient _assistants;
        /// <summary>The authenticated requests to peers.</summary>
        private readonly RequestClient _requests;
        /// <summary>The exchanges reserved for lookups.</summary>
        private readonly LookupSlots _slots;
        /// <summary>The maximum silent nodes that ended lookups keep waiting for.</summary>
        private const int MaxStragglers = 4;
        /// <summary>The queries of ended lookups that still wait for their silent nodes, whose verdict the routing table needs.</summary>
        private readonly List<LookupQuery> _stragglers = new List<LookupQuery>();

        /// <summary>Gets the record of when each distance bucket last had a lookup.</summary>
        internal BucketActivity Buckets { get; }

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="hello">The requests for contacts of which only an endpoint is known.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="swarms">The peers that announced content to this node.</param>
        /// <param name="assistants">The registrations with Traversal nodes.</param>
        /// <param name="requests">The authenticated requests to peers.</param>
        /// <param name="slots">The exchanges reserved for lookups.</param>
        internal PeerDiscovery(NodeContext context, HelloClient hello, PeerDirectory peers, SwarmIndex swarms, AssistantClient assistants,
            RequestClient requests, LookupSlots slots)
        {
            _context = context;
            _hello = hello;
            _peers = peers;
            _swarms = swarms;
            _assistants = assistants;
            _requests = requests;
            _slots = slots;
            Buckets = new BucketActivity(context.NodeId, context.Options.BucketRefreshInterval);
        }

        /// <inheritdoc cref="MajDHTNode.BootstrapAsync(CancellationToken)" />
        internal async Task<int> BootstrapAsync(CancellationToken cancellationToken)
        {
            using var cancellation = _context.OperationCancellation(cancellationToken);
            if (_context.Options.BootstrapEndpoints.Count == 0)
            {
                throw new InvalidOperationException("No bootstrap endpoints are configured.");
            }
            var joined = 0;
            Exception? last = null;
            foreach (var endpoint in _context.Options.BootstrapEndpoints)
            {
                try
                {
                    var peer = await _hello.HelloAsync(endpoint, _context.Options.PreferredTransport, cancellation.Token).ConfigureAwait(false);
                    await _assistants.RegisterBootstrapAssistantAsync(peer, cancellation.Token).ConfigureAwait(false);
                    joined++;
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                {
                    cancellation.Token.ThrowIfCancellationRequested();
                    last = exception;
                    _context.Log(LogLevel.Warning, "Bootstrap endpoint did not answer: ", exception);
                }
            }
            if (joined == 0)
            {
                throw new IOException("No bootstrap endpoint answered.", last);
            }
            await LookupAsync(FindMode.Nodes, _context.NodeId, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Bootstrap and neighbor discovery completed.");
            return joined;
        }

        /// <inheritdoc cref="MajDHTNode.AddPeerAsync(IPEndPoint, DHTTransport?, CancellationToken)" />
        internal async Task<DHTPeer> AddPeerAsync(IPEndPoint endpoint, DHTTransport? preferredTransport, CancellationToken cancellationToken)
        {
            if (endpoint == null || endpoint.Port < 1 || endpoint.Port > 65535 || !NetworkScope.IsUnicast(endpoint.Address))
            {
                throw new ArgumentException("A unicast address and a non-zero port are required.", nameof(endpoint));
            }
            var first = preferredTransport ?? _context.Options.PreferredTransport;
            if (first != DHTTransport.Tcp && first != DHTTransport.Udp)
            {
                throw new ArgumentException("A TCP or UDP transport is required.", nameof(preferredTransport));
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            var peer = await _hello.HelloAsync(NetworkScope.CopyEndpoint(endpoint), first, cancellation.Token).ConfigureAwait(false);
            await _assistants.RegisterBootstrapAssistantAsync(peer, cancellation.Token).ConfigureAwait(false);
            await LookupAsync(FindMode.Nodes, _context.NodeId, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Peer added and neighbor discovery completed.");
            return peer;
        }

        /// <summary>Joins the network through an already known contact at the endpoints known for it.</summary>
        /// <param name="bootstrap">An unexpired remote peer.</param>
        /// <param name="cancellationToken">Cancels joining and initial discovery.</param>
        /// <returns>Completion after authentication and iterative neighbor discovery.</returns>
        /// <exception cref="ArgumentException">The contact is absent or local.</exception>
        /// <exception cref="IOException">The bootstrap node could not be contacted.</exception>
        /// <exception cref="OperationCanceledException">Joining was cancelled.</exception>
        internal async Task JoinAsync(DHTPeer bootstrap, CancellationToken cancellationToken)
        {
            if (bootstrap == null || bootstrap.NodeId == _context.NodeId)
            {
                throw new ArgumentException("A remote bootstrap contact is required.", nameof(bootstrap));
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            using var pong = await _requests.RequestAsync(bootstrap, Operation.Ping, Array.Empty<byte>(), cancellation.Token).ConfigureAwait(false);
            await _assistants.RegisterBootstrapAssistantAsync(bootstrap, cancellation.Token).ConfigureAwait(false);
            await LookupAsync(FindMode.Nodes, _context.NodeId, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Bootstrap authentication and neighbor discovery completed.");
        }

        /// <summary>Learns who listens at an endpoint a download was told about, and admits the node to the routing table.</summary>
        /// <param name="initial">The endpoint.</param>
        /// <param name="cancellationToken">Cancels the exchange.</param>
        /// <returns>The node at the endpoint that answered.</returns>
        /// <exception cref="IOException">Neither transport answered.</exception>
        /// <exception cref="OperationCanceledException">The exchange was cancelled.</exception>
        internal Task<DHTPeer> GreetAsync(InitialPeer initial, CancellationToken cancellationToken)
        {
            return _hello.HelloAsync(initial.Endpoint, initial.First, cancellationToken);
        }

        /// <summary>
        /// Registers this node with another one that just answered, as when joining through it, so that others can reach this node
        /// through NAT.
        /// </summary>
        /// <param name="peer">The other node.</param>
        /// <returns>Completion after the attempt; never faults.</returns>
        internal async Task RegisterInBackgroundAsync(DHTPeer peer)
        {
            try
            {
                await _assistants.RegisterBootstrapAssistantAsync(peer, _context.Lifetime).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Debug, "The registration with an initial peer ended: ", exception);
            }
        }

        /// <summary>Runs the initial bootstrap without failing node startup.</summary>
        /// <returns>Completion after the attempt.</returns>
        internal async Task BootstrapInBackgroundAsync()
        {
            await Task.Yield();
            try
            {
                await BootstrapAsync(_context.Lifetime).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_context.Lifetime.IsCancellationRequested)
            {
            }
            catch (Exception exception) when (PeerExchange.IsPeerFailure(exception) || exception is InvalidOperationException)
            {
                _context.Log(LogLevel.Warning, "Background bootstrap failed: ", exception);
            }
        }

        /// <summary>Checks whether the routing table holds no lookup hop.</summary>
        /// <returns>Whether the node must bootstrap again before it can look anything up.</returns>
        internal bool IsIsolated()
        {
            return _peers.RoutedPeers(_context.NodeId, 1).Count == 0;
        }

        /// <inheritdoc cref="MajDHTNode.FindNodesAsync(string, CancellationToken)" />
        internal async Task<IReadOnlyList<DHTPeer>> FindNodesAsync(string routingId, CancellationToken cancellationToken)
        {
            Crypto.ParseHash(routingId);
            using var cancellation = _context.OperationCancellation(cancellationToken);
            var result = await LookupAsync(FindMode.Nodes, routingId, cancellation.Token).ConfigureAwait(false);
            return result.Nodes.AsReadOnly();
        }

        /// <inheritdoc cref="MajDHTNode.FindPeersAsync(string, CancellationToken)" />
        internal async Task<IReadOnlyList<DHTPeer>> FindPeersAsync(string infoHash, CancellationToken cancellationToken)
        {
            Crypto.ParseHash(infoHash);
            using var cancellation = _context.OperationCancellation(cancellationToken);
            var result = await LookupAsync(FindMode.Peers, infoHash, cancellation.Token).ConfigureAwait(false);
            return result.Peers.AsReadOnly();
        }

        /// <summary>
        /// Runs <see cref="DHTNodeOptions.DisjointLookupPaths"/> independent iterative lookups whose queried node sets never
        /// overlap, then merges their results, so that Sybil nodes capturing one path cannot hide a peer that an honest path
        /// reaches.
        /// </summary>
        /// <param name="mode">Whether to look for nodes only or for swarm peers as well.</param>
        /// <param name="target">The routing identifier or infohash.</param>
        /// <param name="cancellationToken">The lookup lifetime.</param>
        /// <returns>The nearest nodes and, in random order, the other peers of the swarm.</returns>
        internal async Task<LookupResult> LookupAsync(FindMode mode, string target, CancellationToken cancellationToken)
        {
            var seeds = _peers.RoutedPeers(target, _context.Options.BucketSize);
            if (seeds.Count > 0)
            {
                Buckets.Record(target, _context.Uptime);
            }
            var pathCount = Math.Max(1, Math.Min(_context.Options.DisjointLookupPaths, seeds.Count));
            var pathSeeds = new List<DHTPeer>[pathCount];
            for (var path = 0; path < pathCount; path++)
            {
                pathSeeds[path] = new List<DHTPeer>();
            }
            // Distribute the nearest seeds round robin, so every path starts near the target with disjoint nodes.
            for (var index = 0; index < seeds.Count; index++)
            {
                pathSeeds[index % pathCount].Add(seeds[index]);
            }
            var plan = new LookupPlan(_context.Options, _context.NodeId, target, pathCount, _slots.SilenceLimit);
            var paths = new LookupPath[pathCount];
            var walks = new Task<LookupResult>[pathCount];
            for (var path = 0; path < pathCount; path++)
            {
                paths[path] = new LookupPath(plan, path, pathSeeds[path], query => AskAsync(query, mode, target), _context.Lifetime);
                walks[path] = paths[path].RunAsync(cancellationToken);
            }
            LookupResult[] results;
            try
            {
                results = await Task.WhenAll(walks).ConfigureAwait(false);
            }
            finally
            {
                foreach (var path in paths)
                {
                    KeepStragglers(path.Unanswered);
                }
            }
            var nodes = new Dictionary<string, DHTPeer>(StringComparer.Ordinal);
            var peers = new Dictionary<string, DHTPeer>(StringComparer.Ordinal);
            if (mode == FindMode.Peers)
            {
                foreach (var peer in _swarms.Peers(target, SwarmIndex.MaxPeersPerSwarm))
                {
                    peers[peer.NodeId] = peer;
                }
            }
            foreach (var result in results)
            {
                foreach (var node in result.Nodes)
                {
                    nodes[node.NodeId] = node;
                }
                foreach (var peer in result.Peers)
                {
                    peers[peer.NodeId] = peer;
                }
            }
            peers.Remove(_context.NodeId);
            var nearest = new List<DHTPeer>(nodes.Values);
            XorDistanceComparer.Sort(nearest, target);
            if (nearest.Count > _context.Options.BucketSize)
            {
                nearest.RemoveRange(_context.Options.BucketSize, nearest.Count - _context.Options.BucketSize);
            }
            // A random order keeps peers with chosen identifiers from being preferred when the list is cut.
            var swarm = new List<DHTPeer>(peers.Values);
            Crypto.Shuffle(swarm);
            if (swarm.Count > SwarmIndex.MaxPeersPerSwarm)
            {
                swarm.RemoveRange(SwarmIndex.MaxPeersPerSwarm, swarm.Count - SwarmIndex.MaxPeersPerSwarm);
            }
            return new LookupResult(nearest, swarm);
        }

        /// <summary>Lists the queries that outlived their lookups for shutdown draining.</summary>
        /// <returns>A snapshot of the pending replies.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal List<Task> WorkLocked()
        {
            var work = new List<Task>(_stragglers.Count);
            foreach (var query in _stragglers)
            {
                work.Add(query.Reply);
            }
            return work;
        }

        /// <summary>
        /// Lets a few silent queries of an ended lookup run until their request timeout, so that dead nodes are counted as
        /// failed and slow ones are not, and gives the remaining ones up to free their exchanges.
        /// </summary>
        /// <param name="unanswered">The unanswered queries of one ended path.</param>
        private void KeepStragglers(IReadOnlyList<LookupQuery> unanswered)
        {
            lock (_context.Gate)
            {
                _stragglers.RemoveAll(query => query.Reply.IsCompleted);
                foreach (var query in unanswered)
                {
                    var isAlreadyAwaited = _stragglers.Exists(straggler => straggler.Peer.NodeId == query.Peer.NodeId);
                    if (_stragglers.Count < MaxStragglers && !isAlreadyAwaited)
                    {
                        _stragglers.Add(query);
                    }
                    else
                    {
                        query.Abandon();
                    }
                }
            }
        }

        /// <summary>Asks one node of a lookup once an exchange is free, and reports a node that did not answer usefully.</summary>
        /// <param name="query">The query, whose silence is measured from the moment it is sent.</param>
        /// <param name="mode">The lookup mode.</param>
        /// <param name="target">The lookup target.</param>
        /// <returns>The validated response, or null for an unusable node or an abandoned query.</returns>
        private async Task<LookupResult?> AskAsync(LookupQuery query, FindMode mode, string target)
        {
            try
            {
                await _slots.AcquireAsync(query.Token).ConfigureAwait(false);
                try
                {
                    query.MarkSent();
                    return await QueryAsync(query.Peer, mode, target, query.Token).ConfigureAwait(false);
                }
                finally
                {
                    _slots.Release();
                }
            }
            catch (OperationCanceledException) when (query.Token.IsCancellationRequested)
            {
                return null;
            }
            catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
            {
                var isOwnLimit = OutgoingLimitException.Explains(exception);
                if (!query.IsAbandoned && !isOwnLimit)
                {
                    _peers.ReportFailure(query.Peer.NodeId);
                }
                _context.Log(LogLevel.Debug, "Lookup peer was unusable: ", exception);
                return null;
            }
        }

        /// <summary>Performs one authenticated lookup and validates all returned contacts.</summary>
        /// <param name="peer">The queried node.</param>
        /// <param name="mode">The lookup mode.</param>
        /// <param name="target">The lookup target.</param>
        /// <param name="cancellationToken">The query lifetime.</param>
        /// <returns>The validated response.</returns>
        /// <exception cref="IOException">The node did not answer.</exception>
        /// <exception cref="InvalidDataException">The node answered with invalid values.</exception>
        private async Task<LookupResult> QueryAsync(DHTPeer peer, FindMode mode, string target, CancellationToken cancellationToken)
        {
            using var body = new Wire();
            FindMessage.WriteRequest(body, mode, target);
            using var response = await _requests.RequestAsync(peer, Operation.Find, body.WrittenMemory, cancellationToken, RequestRouting.DirectOnly)
                .ConfigureAwait(false);
            using var reader = new Wire(response.Body.Bytes);
            var found = FindMessage.ReadResponse(reader);
            found.Nodes.RemoveAll(referred => !_context.HasRequiredWork(referred.Contact));
            AttachResponderEndpoints(found.Nodes, peer);
            found.Peers.RemoveAll(referred => !_context.HasRequiredWork(referred.Contact));
            AttachResponderEndpoints(found.Peers, peer);
            return new LookupResult(found.Nodes, found.Peers);
        }

        /// <summary>
        /// Replaces the responder's own entries in a returned list with the endpoints this node reached the responder at: a node
        /// lists itself without endpoints because it does not know how others observe it.
        /// </summary>
        /// <param name="peers">The returned peers.</param>
        /// <param name="responder">The queried node at the endpoints known for it.</param>
        private static void AttachResponderEndpoints(List<DHTPeer> peers, DHTPeer responder)
        {
            for (var index = 0; index < peers.Count; index++)
            {
                if (peers[index].NodeId == responder.NodeId)
                {
                    var contact = peers[index].Sequence >= responder.Sequence ? peers[index].Contact : responder.Contact;
                    peers[index] = new DHTPeer(contact, responder.Endpoints);
                }
            }
        }
    }
}
