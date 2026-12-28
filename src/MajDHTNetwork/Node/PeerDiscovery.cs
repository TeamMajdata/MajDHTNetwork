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
    /// <summary>Joins the network and runs iterative lookups for peers, records and providers over disjoint paths.</summary>
    internal sealed class PeerDiscovery
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The owned socket listeners and exchange implementation.</summary>
        private readonly SocketTransport _transport;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The transmission statistics of contacted peers.</summary>
        private readonly PeerStatisticsStore _statistics;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The signed records, provider claims and local content trees.</summary>
        private readonly ContentIndex _index;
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

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="index">The signed records, provider claims and local content trees.</param>
        /// <param name="assistants">The registrations with Traversal nodes.</param>
        /// <param name="requests">The authenticated requests to peers.</param>
        /// <param name="slots">The exchanges reserved for lookups.</param>
        internal PeerDiscovery(PeerLink link, PeerDirectory peers, ContentIndex index, AssistantClient assistants, RequestClient requests,
            LookupSlots slots)
        {
            _context = link.Context;
            _transport = link.Transport;
            _contact = link.Contact;
            _statistics = link.Statistics;
            _peers = peers;
            _index = index;
            _assistants = assistants;
            _requests = requests;
            _slots = slots;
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
                    var peer = await HelloAsync(endpoint, _context.Options.PreferredTransport, cancellation.Token).ConfigureAwait(false);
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
            await LookupAsync(0, _context.NodeId, cancellation.Token).ConfigureAwait(false);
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
            var peer = await HelloAsync(NetworkScope.CopyEndpoint(endpoint), first, cancellation.Token).ConfigureAwait(false);
            await _assistants.RegisterBootstrapAssistantAsync(peer, cancellation.Token).ConfigureAwait(false);
            await LookupAsync(0, _context.NodeId, cancellation.Token).ConfigureAwait(false);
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
            await LookupAsync(0, _context.NodeId, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Bootstrap authentication and neighbor discovery completed.");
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

        /// <summary>
        /// Sends one signed Hello request through one transport and admits the authenticated responder as reachable at that
        /// endpoint.
        /// </summary>
        /// <param name="transport">The transport.</param>
        /// <param name="endpoint">The remote endpoint.</param>
        /// <param name="expectedNodeId">The identity that must answer, or null to accept any identity other than this node's.</param>
        /// <param name="cancellationToken">Cancels the exchange.</param>
        /// <returns>The authenticated remote contact at the endpoint that answered.</returns>
        /// <exception cref="IOException">The endpoint did not answer.</exception>
        /// <exception cref="CryptographicException">The response was forged, miscorrelated or signed by another identity.</exception>
        /// <exception cref="OperationCanceledException">The exchange was cancelled.</exception>
        internal async Task<DHTPeer> HelloAtAsync(DHTTransport transport, IPEndPoint endpoint, string? expectedNodeId,
            CancellationToken cancellationToken)
        {
            var request = new Packet(_contact.LocalContact, Crypto.Random(16), (byte)Operation.Hello, ReadOnlyMemory<byte>.Empty);
            var counter = new TransmissionCounter();
            using var encoded = await _transport.ExchangeAtAsync(transport, endpoint, request.SealHello(_context.Identity), cancellationToken, counter)
                .ConfigureAwait(false);
            // The contact and endpoint read below are copies, so the frame is released when this method ends.
            var response = Packet.Open(_context.Identity, encoded.Bytes);
            var isAcceptedSender = response.Sender.NodeId != _context.NodeId && _context.HasRequiredWork(response.Sender);
            var isCorrelated = isAcceptedSender && response.Kind == (request.Kind | 128)
                && CryptographicOperations.FixedTimeEquals(response.RequestId.Span, request.RequestId.Span);
            var isExpectedNode = expectedNodeId == null || response.Sender.NodeId == expectedNodeId;
            if (!isCorrelated || !isExpectedNode)
            {
                throw new CryptographicException("Hello response sender, operation or correlation mismatch.");
            }
            using var reader = new Wire(ResponseStatus.ReadResult(response.Body));
            var observed = HelloMessage.ReadResponse(reader);
            // The endpoint answered authentically, which proves the responder is reachable there.
            var peer = DHTPeer.Observed(response.Sender, transport, endpoint);
            _peers.ObservePeer(response.Sender, peer.Endpoints[0]);
            _contact.RecordObservation(response.Sender, endpoint.Address, transport, observed);
            // The responder is unknown until it answers, so only answered Hello exchanges enter its statistics.
            _statistics.RecordTransmissions(response.Sender.NodeId, transport, endpoint, counter);
            return peer;
        }

        /// <inheritdoc cref="MajDHTNode.FindNodesAsync(string, CancellationToken)" />
        internal async Task<IReadOnlyList<DHTPeer>> FindNodesAsync(string routingId, CancellationToken cancellationToken)
        {
            Crypto.ParseHash(routingId);
            using var cancellation = _context.OperationCancellation(cancellationToken);
            var result = await LookupAsync(0, routingId, cancellation.Token).ConfigureAwait(false);
            return result.Peers.AsReadOnly();
        }

        /// <inheritdoc cref="MajDHTNode.ResolveAsync(DHTKey, CancellationToken)" />
        internal async Task<DHTRecord?> ResolveAsync(DHTKey key, CancellationToken cancellationToken)
        {
            if (!key.IsValid)
            {
                throw new ArgumentException("An initialized publisher-scoped key is required.", nameof(key));
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            var result = await LookupAsync(1, key.ToString(), cancellation.Token).ConfigureAwait(false);
            if (result.Record != null)
            {
                _index.CacheRecord(result.Record, null);
            }
            return result.Record;
        }

        /// <inheritdoc cref="MajDHTNode.FindProvidersAsync(string, CancellationToken)" />
        internal async Task<IReadOnlyList<DHTPeer>> FindProvidersAsync(string fileHash, CancellationToken cancellationToken)
        {
            Crypto.ParseHash(fileHash);
            using var cancellation = _context.OperationCancellation(cancellationToken);
            var result = await LookupAsync(2, fileHash, cancellation.Token).ConfigureAwait(false);
            return result.Providers.AsReadOnly();
        }

        /// <summary>
        /// Runs <see cref="DHTNodeOptions.DisjointLookupPaths"/> independent iterative lookups whose queried node sets never
        /// overlap, then merges their results, so that Sybil nodes capturing one path cannot hide a record or provider that an
        /// honest path reaches.
        /// </summary>
        /// <param name="mode">Zero for neighbors, one for a key, or two for content providers.</param>
        /// <param name="target">The routing identifier or canonical key.</param>
        /// <param name="cancellationToken">The lookup lifetime.</param>
        /// <returns>The discovered peers, record and provider set.</returns>
        /// <exception cref="InvalidDataException">A publisher signed conflicting content at the same revision.</exception>
        internal async Task<LookupResult> LookupAsync(byte mode, string target, CancellationToken cancellationToken)
        {
            var routingId = mode == 1 ? DHTKey.Parse(target).RoutingId : target;
            var seeds = _peers.RoutedPeers(routingId, _context.Options.BucketSize);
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
            var plan = new LookupPlan(_context.Options, _context.NodeId, routingId, pathCount, _slots.SilenceLimit);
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
            DHTRecord? best = null;
            var closest = new Dictionary<string, DHTPeer>();
            var providers = new Dictionary<string, DHTPeer>();
            if (mode == 1)
            {
                best = _index.FindLiveRecord(target);
            }
            if (mode == 2)
            {
                foreach (var peer in _index.LocalProviders(target))
                {
                    providers[peer.NodeId] = peer;
                }
            }
            foreach (var result in results)
            {
                if (result.Record != null)
                {
                    best = ContentIndex.Newer(best, result.Record);
                }
                foreach (var peer in result.Peers)
                {
                    closest[peer.NodeId] = peer;
                }
                foreach (var provider in result.Providers)
                {
                    providers[provider.NodeId] = provider;
                }
            }
            var closestList = new List<DHTPeer>(closest.Values);
            XorDistanceComparer.Sort(closestList, routingId);
            if (closestList.Count > _context.Options.BucketSize)
            {
                closestList.RemoveRange(_context.Options.BucketSize, closestList.Count - _context.Options.BucketSize);
            }
            var providerList = new List<DHTPeer>(providers.Values);
            XorDistanceComparer.Sort(providerList, routingId);
            if (providerList.Count > 16)
            {
                providerList.RemoveRange(16, providerList.Count - 16);
            }
            return new LookupResult(closestList, best, providerList);
        }

        /// <summary>Learns the signed contact listening at an endpoint and the endpoint it observed for this node.</summary>
        /// <param name="endpoint">The remote endpoint, tried with one transport and then with the other one at the same port.</param>
        /// <param name="first">The transport to try first.</param>
        /// <param name="cancellationToken">Cancels the exchange.</param>
        /// <returns>The authenticated remote contact at the endpoint that answered.</returns>
        /// <exception cref="IOException">Neither transport answered.</exception>
        /// <exception cref="OperationCanceledException">The exchange was cancelled.</exception>
        private async Task<DHTPeer> HelloAsync(IPEndPoint endpoint, DHTTransport first, CancellationToken cancellationToken)
        {
            Exception? last = null;
            for (var attempt = 0; attempt < 2; attempt++)
            {
                var transport = attempt == 0 ? first : NodeContext.OtherTransport(first);
                try
                {
                    return await HelloAtAsync(transport, endpoint, null, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception) || exception is OperationCanceledException)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    last = exception;
                }
            }
            throw new IOException("The endpoint did not answer a Hello request.", last);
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
        /// <param name="target">The canonical lookup target.</param>
        /// <returns>The validated response, or null for an unusable node or an abandoned query.</returns>
        private async Task<LookupResult?> AskAsync(LookupQuery query, byte mode, string target)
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
                var isOwnLimit = exception is OutgoingLimitException || exception.InnerException is OutgoingLimitException;
                if (!query.IsAbandoned && !isOwnLimit)
                {
                    _peers.ReportFailure(query.Peer.NodeId);
                }
                _context.Log(LogLevel.Debug, "Lookup peer was unusable: ", exception);
                return null;
            }
        }

        /// <summary>Performs one authenticated lookup and validates all signed returned values.</summary>
        /// <param name="peer">The queried node.</param>
        /// <param name="mode">The lookup mode.</param>
        /// <param name="target">The canonical lookup target.</param>
        /// <param name="cancellationToken">The query lifetime.</param>
        /// <returns>The validated response.</returns>
        /// <exception cref="IOException">The node did not answer.</exception>
        /// <exception cref="InvalidDataException">The node answered with unrelated or invalid values.</exception>
        private async Task<LookupResult> QueryAsync(DHTPeer peer, byte mode, string target, CancellationToken cancellationToken)
        {
            using var body = new Wire();
            FindMessage.WriteRequest(body, (FindMode)mode, target);
            using var response = await _requests.RequestAsync(peer, Operation.Find, body.WrittenMemory, cancellationToken, RequestRouting.DirectOnly)
                .ConfigureAwait(false);
            using var reader = new Wire(response.Bytes);
            var found = FindMessage.ReadResponse(reader);
            var record = found.Record;
            var peers = found.Peers;
            peers.RemoveAll(referred => !_context.HasRequiredWork(referred.Contact) || referred.Reachability == DHTReachability.Private);
            AttachResponderEndpoints(peers, peer);
            var providers = found.Providers;
            providers.RemoveAll(referred => !_context.HasRequiredWork(referred.Contact) || (referred.Capabilities & DHTCapabilities.Provide) == 0);
            AttachResponderEndpoints(providers, peer);
            if (record != null && (mode != 1 || record.Key.ToString() != target || record.Length > _context.Options.MaxFileSize))
            {
                throw new InvalidDataException("Lookup returned a record for an unrelated key or excessive size.");
            }
            var isCurrent = record != null && _index.IsCurrentRevision(record);
            return new LookupResult(peers, isCurrent ? record : null, providers);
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
