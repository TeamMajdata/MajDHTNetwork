using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork
{
    public sealed partial class MajDHTNode
    {
        /// <summary>Joins the network through every configured bootstrap endpoint, then discovers neighbors.</summary>
        /// <param name="cancellationToken">Cancels joining and initial discovery.</param>
        /// <returns>The number of bootstrap endpoints that answered.</returns>
        /// <remarks>
        /// Each endpoint first returns its signed contact through an unencrypted, signed Hello exchange. The library cannot
        /// authenticate which identity should answer at an endpoint, so configure endpoints only from trusted sources.
        /// </remarks>
        /// <exception cref="InvalidOperationException">The node is not running or no bootstrap endpoint is configured.</exception>
        /// <exception cref="IOException">No configured bootstrap endpoint answered.</exception>
        /// <exception cref="OperationCanceledException">Joining was cancelled.</exception>
        public async Task<int> BootstrapAsync(CancellationToken cancellationToken = default)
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
                    await RegisterBootstrapAssistantsAsync(peer, cancellation.Token).ConfigureAwait(false);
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
            await LookupAsync(0, NodeId, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Bootstrap and neighbor discovery completed.");
            return joined;
        }

        /// <summary>
        /// Adds the node listening at an address and port, for example one a user typed or the application learned through
        /// its own channel: sends a signed Hello request through the transport to try first and, when that fails, through
        /// the other transport at the same port, admits the authenticated responder to the routing table, registers with it
        /// when it is a Traversal node or Forwarder and NAT traversal is enabled, and then discovers this node's neighbors through it.
        /// </summary>
        /// <param name="endpoint">The unicast address and port the node listens on.</param>
        /// <param name="preferredTransport">
        /// The transport to try first, or null for <see cref="DHTNodeOptions.PreferredTransport"/>; the other transport is
        /// tried at the same port when the first one does not answer.
        /// </param>
        /// <param name="cancellationToken">Cancels the exchange and the neighbor discovery.</param>
        /// <returns>The authenticated contact of the node that answered, at the endpoint that answered.</returns>
        /// <remarks>
        /// An endpoint does not identify a node: whoever answers at it becomes a contact, exactly as with a bootstrap
        /// endpoint, so add endpoints from trusted sources only. The node that answered is also returned, so the application
        /// can check or remember its identity.
        /// </remarks>
        /// <exception cref="ArgumentException">The endpoint is null, not unicast or has a zero port, or the transport is invalid.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="IOException">The endpoint did not answer through either transport.</exception>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        public async Task<DHTPeer> AddPeerAsync(IPEndPoint endpoint, DHTTransport? preferredTransport = null, CancellationToken cancellationToken = default)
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
            await RegisterBootstrapAssistantsAsync(peer, cancellation.Token).ConfigureAwait(false);
            await LookupAsync(0, NodeId, cancellation.Token).ConfigureAwait(false);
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
        internal async Task JoinAsync(DHTPeer bootstrap, CancellationToken cancellationToken = default)
        {
            if (bootstrap == null || bootstrap.NodeId == NodeId)
            {
                throw new ArgumentException("A remote bootstrap contact is required.", nameof(bootstrap));
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            using var pong = await RequestAsync(bootstrap, Operation.Ping, Array.Empty<byte>(), cancellation.Token).ConfigureAwait(false);
            await RegisterBootstrapAssistantsAsync(bootstrap, cancellation.Token).ConfigureAwait(false);
            await LookupAsync(0, NodeId, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Bootstrap authentication and neighbor discovery completed.");
        }

        /// <summary>
        /// Registers with a bootstrap node that coordinates traversal and opens a forwarding session when it forwards traffic,
        /// while the respective limits leave room, logging rather than failing on errors.
        /// </summary>
        /// <param name="bootstrap">The authenticated bootstrap peer.</param>
        /// <param name="cancellationToken">Cancels registration.</param>
        /// <returns>Completion after the registration attempts.</returns>
        /// <exception cref="OperationCanceledException">Registration was cancelled.</exception>
        private async Task RegisterBootstrapAssistantsAsync(DHTPeer bootstrap, CancellationToken cancellationToken)
        {
            if ((bootstrap.Capabilities & DHTCapabilities.Traversal) != 0 && _sessions.HasTraversalRoom())
            {
                try
                {
                    await RegisterTraversalAsync(bootstrap, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _context.Log(LogLevel.Warning, "Bootstrap traversal registration failed: ", exception);
                }
            }
            if ((bootstrap.Capabilities & DHTCapabilities.Forwarder) != 0 && _sessions.HasForwarderRoom())
            {
                try
                {
                    await RegisterForwarderAsync(bootstrap, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _context.Log(LogLevel.Warning, "Bootstrap forwarding session failed: ", exception);
                }
            }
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
        private async Task<DHTPeer> HelloAtAsync(DHTTransport transport, IPEndPoint endpoint, string? expectedNodeId,
            CancellationToken cancellationToken)
        {
            var request = new Packet(_contact.LocalContact, Crypto.Random(16), (byte)Operation.Hello, ReadOnlyMemory<byte>.Empty);
            var counter = new TransmissionCounter();
            using var encoded = await _transport.ExchangeAtAsync(transport, endpoint, request.SealHello(_context.Identity), cancellationToken, counter)
                .ConfigureAwait(false);
            // The contact and endpoint read below are copies, so the frame is released when this method ends.
            var response = Packet.Open(_context.Identity, encoded.Bytes);
            var isAcceptedSender = response.Sender.NodeId != NodeId && _context.HasRequiredWork(response.Sender);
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

        /// <summary>Runs the initial bootstrap without failing node startup.</summary>
        /// <returns>Completion after the attempt.</returns>
        private async Task BootstrapInBackgroundAsync()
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

        /// <summary>Finds reachable nodes nearest a SHA-256 routing identifier.</summary>
        /// <param name="routingId">The lowercase SHA-256 target identifier.</param>
        /// <param name="cancellationToken">Cancels the iterative lookup.</param>
        /// <returns>The nearest discovered peers, each at the endpoints observed for it.</returns>
        /// <exception cref="ArgumentException">The routing identifier is invalid.</exception>
        /// <exception cref="OperationCanceledException">The lookup was cancelled.</exception>
        public async Task<IReadOnlyList<DHTPeer>> FindNodesAsync(string routingId, CancellationToken cancellationToken = default)
        {
            Crypto.ParseHash(routingId);
            using var cancellation = _context.OperationCancellation(cancellationToken);
            var result = await LookupAsync(0, routingId, cancellation.Token).ConfigureAwait(false);
            return result.Peers.AsReadOnly();
        }

        /// <summary>Resolves the highest observed unexpired publisher-signed record for a trusted key.</summary>
        /// <param name="key">The owner-scoped lookup key obtained through a trusted application channel.</param>
        /// <param name="cancellationToken">Cancels lookup.</param>
        /// <returns>The authenticated record, or null when no reachable node has it.</returns>
        /// <exception cref="ArgumentException">The key is uninitialized.</exception>
        /// <exception cref="OperationCanceledException">Lookup was cancelled.</exception>
        public async Task<DHTRecord?> ResolveAsync(DHTKey key, CancellationToken cancellationToken = default)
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

        /// <summary>Discovers content providers independently of the alias used to publish the file.</summary>
        /// <param name="fileHash">The SHA-256 digest of the complete file.</param>
        /// <param name="cancellationToken">Cancels provider lookup.</param>
        /// <returns>Peers advertising content-providing capability, each at the endpoints observed for it.</returns>
        /// <exception cref="ArgumentException">The hash is invalid.</exception>
        /// <exception cref="OperationCanceledException">Lookup was cancelled.</exception>
        public async Task<IReadOnlyList<DHTPeer>> FindProvidersAsync(string fileHash, CancellationToken cancellationToken = default)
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
        private async Task<LookupResult> LookupAsync(byte mode, string target, CancellationToken cancellationToken)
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
            var budget = new LookupBudget(_context.Options.MaxLookupQueries, pathCount);
            var paths = new Task<LookupResult>[pathCount];
            for (var path = 0; path < pathCount; path++)
            {
                paths[path] = LookupPathAsync(mode, target, routingId, pathSeeds[path], budget, path, cancellationToken);
            }
            var results = await Task.WhenAll(paths).ConfigureAwait(false);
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

        /// <summary>Queries closer peers of one lookup path in bounded parallel rounds until its nearest set is exhausted.</summary>
        /// <param name="mode">Zero for neighbors, one for a key, or two for content providers.</param>
        /// <param name="target">The routing identifier or canonical key.</param>
        /// <param name="routingId">The routing identifier of the target.</param>
        /// <param name="seeds">The path's initial contacts.</param>
        /// <param name="budget">The node claims shared by every path and the per-path query budgets.</param>
        /// <param name="path">The index of this path in the budget.</param>
        /// <param name="cancellationToken">The lookup lifetime.</param>
        /// <returns>The path's responsive nearest contacts, best record and providers.</returns>
        /// <exception cref="InvalidDataException">A publisher signed conflicting content at the same revision.</exception>
        private async Task<LookupResult> LookupPathAsync(byte mode, string target, string routingId, List<DHTPeer> seeds, LookupBudget budget, int path,
            CancellationToken cancellationToken)
        {
            var candidates = new Dictionary<string, DHTPeer>();
            var providers = new Dictionary<string, DHTPeer>();
            var responsive = new HashSet<string>();
            DHTRecord? best = null;
            foreach (var peer in seeds)
            {
                candidates[peer.NodeId] = peer;
            }
            while (!budget.Exhausted(path))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var ordered = new List<DHTPeer>(candidates.Values);
                XorDistanceComparer.Sort(ordered, routingId);
                if (ordered.Count > _context.Options.BucketSize)
                {
                    ordered.RemoveRange(_context.Options.BucketSize, ordered.Count - _context.Options.BucketSize);
                }
                var batch = new List<Task<LookupResult?>>();
                var queried = new List<DHTPeer>();
                foreach (var peer in ordered)
                {
                    // A node claimed by another path is never queried again, which keeps the paths disjoint.
                    if (!budget.TryClaim(path, peer.NodeId))
                    {
                        continue;
                    }
                    queried.Add(peer);
                    batch.Add(QueryLookupAsync(peer, mode, target, cancellationToken));
                    if (batch.Count >= _context.Options.LookupParallelism || budget.Exhausted(path))
                    {
                        break;
                    }
                }
                if (batch.Count == 0)
                {
                    break;
                }
                var replies = await Task.WhenAll(batch).ConfigureAwait(false);
                for (var replyIndex = 0; replyIndex < replies.Length; replyIndex++)
                {
                    var reply = replies[replyIndex];
                    if (reply == null)
                    {
                        candidates.Remove(queried[replyIndex].NodeId);
                        continue;
                    }
                    responsive.Add(queried[replyIndex].NodeId);
                    foreach (var peer in reply.Peers)
                    {
                        var isReachableRemote = peer.NodeId != NodeId && peer.Reachability != DHTReachability.Private;
                        var isOwnedByPath = isReachableRemote && (!budget.IsClaimed(peer.NodeId) || responsive.Contains(peer.NodeId));
                        var fitsCandidates = isOwnedByPath
                            && (candidates.Count < _context.Options.MaxLookupQueries * 16 || candidates.ContainsKey(peer.NodeId));
                        if (fitsCandidates)
                        {
                            if (!candidates.TryGetValue(peer.NodeId, out var existing) || peer.Sequence > existing.Sequence)
                            {
                                candidates[peer.NodeId] = peer;
                            }
                        }
                    }
                    if (reply.Record != null && mode == 1 && reply.Record.Key.ToString() == target)
                    {
                        if (_index.IsCurrentRevision(reply.Record))
                        {
                            best = ContentIndex.Newer(best, reply.Record);
                        }
                    }
                    foreach (var provider in reply.Providers)
                    {
                        if ((provider.Capabilities & DHTCapabilities.Provide) != 0 && providers.Count < _context.Options.MaxLookupQueries * 16)
                        {
                            providers[provider.NodeId] = provider;
                        }
                    }
                }
            }
            var closest = new List<DHTPeer>();
            foreach (var candidate in candidates.Values)
            {
                if (responsive.Contains(candidate.NodeId))
                {
                    closest.Add(candidate);
                }
            }
            return new LookupResult(closest, best, new List<DHTPeer>(providers.Values));
        }

        /// <summary>
        /// Shares the claimed nodes between the disjoint paths of one lookup and gives every path its own query budget, so a
        /// path captured by Sybil referrals cannot exhaust the queries of the honest paths.
        /// </summary>
        private sealed class LookupBudget
        {
            /// <summary>Protects the claimed nodes and counters.</summary>
            private readonly object _gate = new object();
            /// <summary>The nodes claimed by any path.</summary>
            private readonly HashSet<string> _claimed = new HashSet<string>(StringComparer.Ordinal);
            /// <summary>The queries used by each path.</summary>
            private readonly int[] _used;
            /// <summary>The maximum queries of one path.</summary>
            private readonly int _limitPerPath;

            /// <summary>Creates a budget.</summary>
            /// <param name="limit">The maximum queried nodes of the whole lookup, divided between the paths.</param>
            /// <param name="paths">The number of paths.</param>
            internal LookupBudget(int limit, int paths)
            {
                _used = new int[paths];
                _limitPerPath = Math.Max(1, (limit + paths - 1) / paths);
            }

            /// <summary>Gets whether a path has used all of its queries.</summary>
            /// <param name="path">The path index.</param>
            /// <returns>Whether the path's budget is exhausted.</returns>
            internal bool Exhausted(int path)
            {
                lock (_gate)
                {
                    return _used[path] >= _limitPerPath;
                }
            }

            /// <summary>Claims a node for a path.</summary>
            /// <param name="path">The path index.</param>
            /// <param name="nodeId">The node identifier.</param>
            /// <returns>Whether the node was unclaimed and the path's budget allowed another query.</returns>
            internal bool TryClaim(int path, string nodeId)
            {
                lock (_gate)
                {
                    if (_used[path] >= _limitPerPath || !_claimed.Add(nodeId))
                    {
                        return false;
                    }
                    _used[path]++;
                    return true;
                }
            }

            /// <summary>Checks whether any path has claimed a node.</summary>
            /// <param name="nodeId">The node identifier.</param>
            /// <returns>Whether the node is claimed.</returns>
            internal bool IsClaimed(string nodeId)
            {
                lock (_gate)
                {
                    return _claimed.Contains(nodeId);
                }
            }
        }

        /// <summary>Performs one authenticated lookup and validates all signed returned values.</summary>
        /// <param name="peer">The queried node.</param>
        /// <param name="mode">The lookup mode.</param>
        /// <param name="target">The canonical lookup target.</param>
        /// <param name="cancellationToken">The lookup lifetime.</param>
        /// <returns>The validated response, or null for an unusable peer.</returns>
        private async Task<LookupResult?> QueryLookupAsync(DHTPeer peer, byte mode, string target, CancellationToken cancellationToken)
        {
            using var body = new Wire();
            FindMessage.WriteRequest(body, (FindMode)mode, target);
            try
            {
                using var response = await RequestAsync(peer, Operation.Find, body.WrittenMemory, cancellationToken).ConfigureAwait(false);
                using var reader = new Wire(response.Bytes);
                var found = FindMessage.ReadResponse(reader);
                var record = found.Record;
                var peers = found.Peers;
                peers.RemoveAll(referred => !_context.HasRequiredWork(referred.Contact));
                AttachResponderEndpoints(peers, peer);
                var providers = found.Providers;
                providers.RemoveAll(referred => !_context.HasRequiredWork(referred.Contact));
                AttachResponderEndpoints(providers, peer);
                if (record != null && (mode != 1 || record.Key.ToString() != target || record.Length > _context.Options.MaxFileSize))
                {
                    throw new InvalidDataException("Lookup returned a record for an unrelated key or excessive size.");
                }
                return new LookupResult(peers, record, providers);
            }
            catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
            {
                cancellationToken.ThrowIfCancellationRequested();
                _peers.Forget(peer.NodeId);
                _context.Log(LogLevel.Debug, "Lookup peer was unusable: ", exception);
                return null;
            }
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

        /// <summary>
        /// Refreshes contact leases, retries bootstrap while isolated, schedules reachability checks and starts reannouncing
        /// locally available content on a cancellable interval.
        /// </summary>
        /// <returns>Completion when the node stops and the last reannouncement pass has ended.</returns>
        private async Task MaintainAsync()
        {
            try
            {
                while (!_context.Lifetime.IsCancellationRequested)
                {
                    await Task.Delay(_context.Options.MaintenanceInterval, _context.Lifetime).ConfigureAwait(false);
                    bool checkReachability;
                    lock (_context.Gate)
                    {
                        _contact.RefreshLocalContactLocked();
                        _index.PruneLocked();
                        checkReachability = _lastReachabilityCheck + _context.Options.ReachabilityCheckInterval <= DateTimeOffset.UtcNow;
                    }
                    if (_context.Options.BootstrapEndpoints.Count != 0 && _peers.RoutedPeers(NodeId, 1).Count == 0)
                    {
                        await BootstrapInBackgroundAsync().ConfigureAwait(false);
                    }
                    if (checkReachability)
                    {
                        TriggerReachabilityCheck();
                    }
                    await LookupAsync(0, NodeId, _context.Lifetime).ConfigureAwait(false);
                    // A pass can yield to publications for a long time, so it runs apart from this loop, which keeps renewing
                    // the contact and pruning on time; the next pass starts at the first interval after it ended.
                    if (_reannouncement.IsCompleted)
                    {
                        _reannouncement = ReannounceInBackgroundAsync();
                    }
                }
            }
            catch (OperationCanceledException) when (_context.Lifetime.IsCancellationRequested)
            {
            }
            catch (Exception exception)
            {
                if (!_context.Lifetime.IsCancellationRequested)
                {
                    _context.Log(LogLevel.Error, "Maintenance stopped: ", exception);
                }
            }
            finally
            {
                await _reannouncement.ConfigureAwait(false);
            }
        }

        /// <summary>Runs one scheduled reannouncement pass apart from the maintenance loop and logs its unexpected failure.</summary>
        /// <returns>Completion after the pass, also when it failed or the node stopped.</returns>
        private async Task ReannounceInBackgroundAsync()
        {
            try
            {
                await ReannounceLocalRecordsAsync(true, _context.Lifetime).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_context.Lifetime.IsCancellationRequested)
            {
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Warning, "Maintenance reannouncement failed: ", exception);
            }
        }

        /// <inheritdoc cref="ContentIndex.LocalRecordsToReannounce" />
        internal List<(DHTRecord Record, long Deadline)> LocalRecordsToReannounce(bool scheduled)
        {
            return _index.LocalRecordsToReannounce(scheduled);
        }

        /// <summary>
        /// Reannounces the records <see cref="ContentIndex.LocalRecordsToReannounce"/> lists, as many at once as
        /// <see cref="MaxConcurrentReplications"/> allows and earliest deadline first. Each reannouncement first yields to
        /// publications until its deadline, then drops out if the wait made it unnecessary.
        /// </summary>
        /// <param name="scheduled">
        /// Whether this is a scheduled maintenance pass; false after a contact change, because every provider claim must then
        /// carry the new contact without waiting for publications.
        /// </param>
        /// <param name="cancellationToken">The node lifetime.</param>
        /// <returns>Completion after every announcement attempt.</returns>
        /// <exception cref="OperationCanceledException">The node stopped.</exception>
        internal async Task ReannounceLocalRecordsAsync(bool scheduled, CancellationToken cancellationToken)
        {
            var reannouncements = _index.LocalRecordsToReannounce(scheduled);
            if (reannouncements.Count == 0)
            {
                return;
            }
            _context.Log(LogLevel.Debug, scheduled ? "Maintenance is reannouncing local records." : "Reannouncing local records with the changed contact.");
            await ForEachAsync(reannouncements, MaxConcurrentReplications, async reannouncement =>
            {
                try
                {
                    await _replications.YieldToPublicationsAsync(reannouncement.Deadline, cancellationToken).ConfigureAwait(false);
                    var record = _index.PendingReannouncement(reannouncement.Record, scheduled);
                    if (record == null)
                    {
                        return;
                    }
                    if (record.IsWithdrawn)
                    {
                        await AnnounceWithdrawalAsync(record, null, publication: false, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        await AnnounceRecordAsync(record, publication: false, cancellationToken).ConfigureAwait(false);
                    }
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _context.Log(LogLevel.Warning, "Maintenance announcement failed: ", exception);
                }
            }).ConfigureAwait(false);
        }

        /// <summary>Keeps the validated result of one lookup or lookup round.</summary>
        private sealed class LookupResult
        {
            /// <summary>The closest returned contacts.</summary>
            internal List<DHTPeer> Peers { get; }
            /// <summary>The matching signed publication, if any.</summary>
            internal DHTRecord? Record { get; }
            /// <summary>The live content-provider contacts.</summary>
            internal List<DHTPeer> Providers { get; }

            /// <summary>Creates a lookup result snapshot.</summary>
            /// <param name="peers">The closest peers.</param>
            /// <param name="record">The matching record.</param>
            /// <param name="providers">The known providers.</param>
            internal LookupResult(List<DHTPeer> peers, DHTRecord? record, List<DHTPeer> providers)
            {
                Peers = peers;
                Record = record;
                Providers = providers;
            }
        }
    }
}
