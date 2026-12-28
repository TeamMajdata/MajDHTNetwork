using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>Runs an authenticated DHT participant, content provider and optional Traversal node or Forwarder.</summary>
    public sealed class MajDHTNode : IDisposable, IAsyncDisposable
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The transmission statistics of contacted peers.</summary>
        private readonly PeerStatisticsStore _statistics;
        /// <summary>The sessions this node keeps with Traversal nodes and Forwarders.</summary>
        private readonly AssistantSessionTable _sessions;
        /// <summary>The authenticated punched routes.</summary>
        private readonly DirectRouteTable _routes;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The signed records, provider claims and local content trees.</summary>
        private readonly ContentIndex _index;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The keepalive of punched routes.</summary>
        private readonly RouteKeepAlive _keepAlive;
        /// <summary>The active direct introductions.</summary>
        private readonly PunchSessions _punches;
        /// <summary>The dial-back checks of this node's public reachability.</summary>
        private readonly ReachabilityChecker _reachability;
        /// <summary>The registrations with Traversal nodes and Forwarders.</summary>
        private readonly AssistantClient _assistants;
        /// <summary>The negotiation of direct paths through a Traversal node.</summary>
        private readonly PunchCoordinator _punching;
        /// <summary>The dial-backs arranged and sent for other nodes.</summary>
        private readonly DialBackService _dialBackService;
        /// <summary>The bootstrap and iterative lookups.</summary>
        private readonly PeerDiscovery _discovery;
        /// <summary>The replication of signed records to the nodes nearest their keys.</summary>
        private readonly RecordReplicator _replicator;
        /// <summary>The renewal of local announcements.</summary>
        private readonly RecordReannouncer _reannouncer;
        /// <summary>The publication, replication and withdrawal of records.</summary>
        private readonly ContentPublisher _publisher;
        /// <summary>The authenticated block transfers.</summary>
        private readonly BlockDownloader _downloads;
        /// <summary>The verified content downloads.</summary>
        private readonly ContentDownloader _downloader;
        /// <summary>The handling of incoming requests.</summary>
        private readonly RequestDispatcher _dispatcher;
        /// <summary>The periodic maintenance.</summary>
        private readonly NodeMaintenance _maintenance;
        /// <summary>The export and restoration of the routing table.</summary>
        private readonly RoutingSnapshots _snapshots;
        /// <summary>Serializes start and stop operations.</summary>
        private readonly SemaphoreSlim _lifecycle = new SemaphoreSlim(1, 1);
        /// <summary>The owned socket listeners and exchange implementation.</summary>
        private readonly SocketTransport _transport;
        /// <summary>The initial background bootstrap through the configured endpoints.</summary>
        private Task _bootstrap = Task.CompletedTask;
        /// <summary>The cancellation callback for an external lifetime token.</summary>
        private CancellationTokenRegistration _externalCancellation;

        /// <summary>Gets the node's stable public identity fingerprint.</summary>
        public string NodeId => _context.NodeId;

        /// <summary>Gets the currently signed local contact after startup.</summary>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        public DHTContact LocalContact => _contact.LocalContact;
        /// <summary>
        /// Gets the currently signed local contact paired with the endpoints this node listens on, for handing to another node
        /// out of band, such as a bootstrap contact passed between processes on one host. Remote nodes learn this node's
        /// endpoints by observing its packets, never from the contact; a wildcard listener is paired with its loopback address.
        /// </summary>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        public DHTPeer LocalPeer
        {
            get
            {
                _context.EnsureRunning();
                lock (_context.Gate)
                {
                    return new DHTPeer(_contact.CurrentLocked, ListenerEndpoints());
                }
            }
        }
        /// <summary>Gets a snapshot of all known live peers, each at the endpoints this node observed for it.</summary>
        public IReadOnlyList<DHTPeer> KnownPeers => _peers.RoutedPeers(NodeId, 4096).AsReadOnly();

        /// <summary>
        /// Gets copies of the external addresses of this node, at most one per address family, as confirmed by Traversal nodes,
        /// Forwarders and Hello responders in at least two distinct networks; empty until confirmed.
        /// </summary>
        public IReadOnlyList<IPAddress> ExternalAddresses => _contact.ExternalAddresses;

        /// <summary>Gets a snapshot of the statistics of every peer contacted during this node's lifetime.</summary>
        public IReadOnlyList<DHTPeerStatistics> PeerStatistics => _statistics.PeerStatistics;

        /// <inheritdoc cref="RecordReplicator.Replications" />
        internal ReplicationGate Replications => _replicator.Replications;

        /// <summary>Constructs an unstarted node without performing filesystem access.</summary>
        /// <param name="options">Listener, resource and protocol limits, or defaults.</param>
        /// <param name="identity">
        /// A stable identity reaching <see cref="DHTNodeOptions.IdentityWorkBits"/>, or null to create one with
        /// <see cref="DHTIdentity.Create"/>, which can take seconds; create and persist identities ahead of time instead.
        /// </param>
        /// <param name="contentStore">A concurrent caller-owned block store, or a bounded 64 MiB memory cache.</param>
        /// <param name="routingTable">
        /// An unbound thread-safe routing table that this node initializes and owns, or a new <see cref="KademliaDHTRoutingTable"/>.
        /// </param>
        /// <param name="routeSelector">A thread-safe route selection, or a <see cref="DefaultDHTRouteSelector"/>; it may be shared.</param>
        /// <param name="contentFallback">
        /// An optional thread-safe source that can make requested but locally unavailable content available on demand, or null
        /// to refuse such block requests.
        /// </param>
        /// <exception cref="ArgumentException">The supplied options are invalid, or the identity does not reach the required work.</exception>
        /// <exception cref="InvalidOperationException">The routing table is already bound to another node.</exception>
        public MajDHTNode(DHTNodeOptions? options = null, DHTIdentity? identity = null, IDHTContentStore? contentStore = null,
            IDHTRoutingTable? routingTable = null, IDHTRouteSelector? routeSelector = null, IDHTContentFallback? contentFallback = null)
        {
            var settings = (options ?? new DHTNodeOptions()).Snapshot();
            var self = identity ?? DHTIdentity.Create(settings.IdentityWorkBits);
            if (settings.IdentityWorkBits != 0 && self.IdentityWork < settings.IdentityWorkBits)
            {
                throw new ArgumentException("The identity does not reach the configured identity work; create it with DHTIdentity.Create.",
                    nameof(identity));
            }
            _context = new NodeContext(settings, self);
            _statistics = new PeerStatisticsStore();
            _sessions = new AssistantSessionTable(_context);
            _routes = new DirectRouteTable(_context);
            // These handlers only run once the node has started, when every component exists.
            _transport = new SocketTransport(settings,
                (encoded, transport, source, cancellationToken) => _dispatcher!.HandleAsync(encoded, transport, source, cancellationToken), settings.Logger);
            _contact = new LocalContactState(_context, _sessions, () => _reannouncer!.ScheduleContactAnnouncementLocked(),
                () => _reachability!.TriggerReachabilityCheck());
            var link = new PeerLink(_context, _transport, _contact, new PeerExchange(_context, _transport, _statistics), _statistics);
            var hosted = new HostedRegistry(_context);
            var quota = new ProbeQuota(_context, ProbeQuota.DefaultWindow);
            var store = contentStore ?? new MemoryDHTContentStore();
            var routing = routingTable ?? new KademliaDHTRoutingTable();
            routing.Initialize(NodeId, settings.BucketSize);
            _peers = new PeerDirectory(link, hosted, quota, routing);
            _index = new ContentIndex(_context, _contact);
            _punches = new PunchSessions(link, hosted, _routes);
            _keepAlive = new RouteKeepAlive(link, _routes);
            var requester = new AssistantRequester(link, _peers);
            _reachability = new ReachabilityChecker(link, _sessions, requester);
            _assistants = new AssistantClient(link, _sessions, requester, _punches, _reachability);
            _punching = new PunchCoordinator(_context, requester, _assistants, _punches);
            var planner = new RoutePlanner(link, _sessions, _peers, routeSelector ?? new DefaultDHTRouteSelector());
            var direct = new DirectExchanger(link, hosted, _routes, planner);
            var requests = new RequestClient(link, _peers, planner, direct, _punching);
            _discovery = new PeerDiscovery(link, _peers, _index, _assistants, requests);
            _snapshots = new RoutingSnapshots(_context, _peers, _discovery, _assistants);
            _replicator = new RecordReplicator(link, _index, _discovery, requests);
            _reannouncer = new RecordReannouncer(_context, _index, _replicator);
            _publisher = new ContentPublisher(_context, _index, _discovery, _replicator, store);
            var blocks = new LocalBlockReader(_context, _index, store, contentFallback);
            _downloads = new BlockDownloader(link, requests, blocks, store);
            _downloader = new ContentDownloader(link, _index, _discovery, _replicator, _downloads);
            _dialBackService = new DialBackService(link, _peers, quota, requests);
            var forwarding = new ForwardService(_context, hosted, _punches, _peers, requests);
            var traversal = new TraversalService(_context, hosted, _punches, _dialBackService, _reachability);
            var content = new ContentService(_context, _peers, _index, blocks);
            _dispatcher = new RequestDispatcher(link, _peers, content, forwarding, traversal);
            _maintenance = new NodeMaintenance(_context, _contact, _index, _discovery, _reannouncer, _reachability);
        }

        /// <summary>
        /// Binds listeners and starts a single-use node, its background maintenance and, when bootstrap endpoints are
        /// configured, a background bootstrap.
        /// </summary>
        /// <param name="cancellationToken">An optional lifetime token; cancellation stops listener work.</param>
        /// <returns>Completion once listeners are bound and the signed contact is available.</returns>
        /// <exception cref="InvalidOperationException">The node was already started or stopped.</exception>
        /// <exception cref="System.Net.Sockets.SocketException">A requested port could not be bound.</exception>
        /// <exception cref="OperationCanceledException">Startup was cancelled.</exception>
        public async Task StartAsync(CancellationToken cancellationToken = default)
        {
            await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (_context.IsStarted || _context.IsStopped)
                {
                    throw new InvalidOperationException("A MajDHTNode instance can only be started once.");
                }
                _transport.Bind();
                lock (_context.Gate)
                {
                    _contact.RefreshLocalContactLocked();
                    _context.MarkStarted();
                }
                _transport.Run();
                _externalCancellation = cancellationToken.Register(() =>
                {
                    _context.CancelLifetime();
                    _transport.Stop();
                });
                _maintenance.Start();
                _keepAlive.StartRouteKeepAlive();
                if (_context.Options.BootstrapEndpoints.Count != 0)
                {
                    _bootstrap = _discovery.BootstrapInBackgroundAsync();
                }
                _context.Log(LogLevel.Information, "Node listeners started.");
            }
            catch
            {
                if (!_context.IsStarted)
                {
                    _context.Stop();
                    await _transport.DisposeAsync().ConfigureAwait(false);
                }
                throw;
            }
            finally
            {
                _lifecycle.Release();
            }
        }

        /// <summary>Stops listeners, cancels pending node work and drains incoming handlers.</summary>
        /// <returns>Completion after transport and maintenance shutdown.</returns>
        public async Task StopAsync()
        {
            await _lifecycle.WaitAsync().ConfigureAwait(false);
            try
            {
                if (_context.IsStopped)
                {
                    return;
                }
                _context.Stop();
                _externalCancellation.Dispose();
                await _transport.DisposeAsync().ConfigureAwait(false);
                await _maintenance.Work.ConfigureAwait(false);
                await _bootstrap.ConfigureAwait(false);
                await DrainAssistanceAsync().ConfigureAwait(false);
                _context.Log(LogLevel.Information, "Node stopped.");
            }
            finally
            {
                _lifecycle.Release();
            }
        }

        /// <summary>Stops and drains the node asynchronously; caller-owned identity and store remain usable.</summary>
        /// <returns>Completion after shutdown.</returns>
        public async ValueTask DisposeAsync()
        {
            await StopAsync().ConfigureAwait(false);
        }

        /// <summary>Stops and drains the node synchronously; asynchronous disposal is preferred.</summary>
        public void Dispose()
        {
            StopAsync().GetAwaiter().GetResult();
        }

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
        public Task<int> BootstrapAsync(CancellationToken cancellationToken = default)
        {
            return _discovery.BootstrapAsync(cancellationToken);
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
        public Task<DHTPeer> AddPeerAsync(IPEndPoint endpoint, DHTTransport? preferredTransport = null, CancellationToken cancellationToken = default)
        {
            return _discovery.AddPeerAsync(endpoint, preferredTransport, cancellationToken);
        }

        /// <summary>Finds reachable nodes nearest a SHA-256 routing identifier.</summary>
        /// <param name="routingId">The lowercase SHA-256 target identifier.</param>
        /// <param name="cancellationToken">Cancels the iterative lookup.</param>
        /// <returns>The nearest discovered peers, each at the endpoints observed for it.</returns>
        /// <exception cref="ArgumentException">The routing identifier is invalid.</exception>
        /// <exception cref="OperationCanceledException">The lookup was cancelled.</exception>
        public Task<IReadOnlyList<DHTPeer>> FindNodesAsync(string routingId, CancellationToken cancellationToken = default)
        {
            return _discovery.FindNodesAsync(routingId, cancellationToken);
        }

        /// <summary>Resolves the highest observed unexpired publisher-signed record for a trusted key.</summary>
        /// <param name="key">The owner-scoped lookup key obtained through a trusted application channel.</param>
        /// <param name="cancellationToken">Cancels lookup.</param>
        /// <returns>The authenticated record, or null when no reachable node has it.</returns>
        /// <exception cref="ArgumentException">The key is uninitialized.</exception>
        /// <exception cref="OperationCanceledException">Lookup was cancelled.</exception>
        public Task<DHTRecord?> ResolveAsync(DHTKey key, CancellationToken cancellationToken = default)
        {
            return _discovery.ResolveAsync(key, cancellationToken);
        }

        /// <summary>Discovers content providers independently of the alias used to publish the file.</summary>
        /// <param name="fileHash">The SHA-256 digest of the complete file.</param>
        /// <param name="cancellationToken">Cancels provider lookup.</param>
        /// <returns>Peers advertising content-providing capability, each at the endpoints observed for it.</returns>
        /// <exception cref="ArgumentException">The hash is invalid.</exception>
        /// <exception cref="OperationCanceledException">Lookup was cancelled.</exception>
        public Task<IReadOnlyList<DHTPeer>> FindProvidersAsync(string fileHash, CancellationToken cancellationToken = default)
        {
            return _discovery.FindProvidersAsync(fileHash, cancellationToken);
        }

        /// <summary>
        /// Exports the routing table: the identity and observed endpoints of every contact currently used as a lookup hop,
        /// nearest to this node first. Persist the result with the application's storage and pass it to
        /// <see cref="RestoreRoutingTableAsync"/> after a restart, so the node rejoins through the nodes it already knew
        /// instead of depending on bootstrap endpoints alone.
        /// </summary>
        /// <returns>An owned snapshot without signatures, keys or content; it may describe no contacts.</returns>
        /// <remarks>
        /// The snapshot keeps endpoints rather than signed contacts: contact leases last at most a day, so a snapshot restored
        /// later has to ask every endpoint for its current signed contact anyway. It can be taken at any time, including
        /// before the node starts and after it stopped.
        /// </remarks>
        public byte[] ExportRoutingTable()
        {
            return _snapshots.ExportRoutingTable();
        }

        /// <summary>
        /// Restores a routing table exported by <see cref="ExportRoutingTable"/>: asks the saved endpoints for their current
        /// signed contacts, admits every node that still answers under its saved identity, registers with the answering
        /// Traversal nodes and Forwarders when NAT traversal is enabled, and then discovers this node's current neighbors.
        /// Endpoints that no longer answer, or answer under another identity, are skipped.
        /// </summary>
        /// <param name="snapshot">The exported snapshot.</param>
        /// <param name="cancellationToken">Cancels the restoration.</param>
        /// <returns>The number of saved contacts that answered and were admitted; zero when none did.</returns>
        /// <remarks>
        /// At most sixteen saved contacts, and at most half of <see cref="DHTNodeOptions.MaxConcurrentRequests"/>, are
        /// contacted at once, each at its saved endpoints in order with the preferred transport first, so a snapshot full of
        /// unreachable nodes costs a few request timeouts per sixteen contacts.
        /// Whoever answers at a saved endpoint under the saved identity becomes a contact, so, like bootstrap endpoints, a
        /// snapshot must come from the application's own trusted storage. Restoring and bootstrapping combine freely.
        /// </remarks>
        /// <exception cref="InvalidDataException">The snapshot is malformed.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="OperationCanceledException">The restoration was cancelled.</exception>
        public Task<int> RestoreRoutingTableAsync(ReadOnlyMemory<byte> snapshot, CancellationToken cancellationToken = default)
        {
            return _snapshots.RestoreRoutingTableAsync(snapshot, cancellationToken);
        }

        /// <summary>Registers the node's bound TCP and UDP endpoints with a Traversal node and maintains the leases until shutdown.</summary>
        /// <param name="traversal">A Traversal node at the endpoints observed for it.</param>
        /// <param name="cancellationToken">Cancels initial registration; successful registrations subsequently follow the node lifetime.</param>
        /// <returns>Completion after at least one common transport has registered.</returns>
        /// <exception cref="ArgumentException">The peer cannot coordinate traversal or has no observed endpoint.</exception>
        /// <exception cref="InvalidOperationException">The node is not running or traversal is disabled.</exception>
        /// <exception cref="IOException">No common transport could register or the Traversal node limit was reached.</exception>
        /// <exception cref="OperationCanceledException">Registration was cancelled.</exception>
        public Task RegisterTraversalAsync(DHTPeer traversal, CancellationToken cancellationToken = default)
        {
            return _assistants.RegisterTraversalAsync(traversal, cancellationToken);
        }

        /// <summary>
        /// Opens a forwarding session with a Forwarder over every common transport and keeps it alive until shutdown, so the
        /// Forwarder can deliver traffic from other peers to this node at the endpoint it observed.
        /// </summary>
        /// <param name="forwarder">A Forwarder at the endpoints observed for it.</param>
        /// <param name="cancellationToken">Cancels the initial session; successful sessions subsequently follow the node lifetime.</param>
        /// <returns>Completion after at least one common transport has opened a session.</returns>
        /// <exception cref="ArgumentException">The peer does not forward traffic or has no observed endpoint.</exception>
        /// <exception cref="InvalidOperationException">The node is not running or NAT traversal is disabled.</exception>
        /// <exception cref="IOException">No common transport opened a session or the Forwarder limit was reached.</exception>
        /// <exception cref="OperationCanceledException">The session was cancelled.</exception>
        public Task RegisterForwarderAsync(DHTPeer forwarder, CancellationToken cancellationToken = default)
        {
            return _assistants.RegisterForwarderAsync(forwarder, cancellationToken);
        }

        /// <summary>Asks a Traversal node to introduce this node and a peer, probes simultaneously, and retains an authenticated direct route. This node registers for the introduction itself and needs no maintained registration.</summary>
        /// <param name="peer">The final peer, which must hold a registration with the Traversal node.</param>
        /// <param name="traversal">The Traversal node that holds the peer's registration.</param>
        /// <param name="transport">The TCP or UDP transport to punch.</param>
        /// <param name="cancellationToken">Cancels negotiation and the local probe.</param>
        /// <returns>True when a direct probe or incoming peer probe was authenticated; otherwise false when negotiation or probing timed out.</returns>
        /// <exception cref="ArgumentException">The peer, Traversal node or transport is invalid.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="OperationCanceledException">The caller or node lifetime was cancelled.</exception>
        public Task<bool> TryPunchAsync(DHTPeer peer, DHTPeer traversal, DHTTransport transport, CancellationToken cancellationToken = default)
        {
            return _punching.TryPunchAsync(peer, traversal, transport, cancellationToken);
        }

        /// <summary>Reads a caller-owned stream, signs its manifest and announces it to nearby DHT nodes.</summary>
        /// <param name="name">The case-sensitive name in this identity's key namespace.</param>
        /// <param name="source">A readable stream positioned at the beginning of the intended content; remains open.</param>
        /// <param name="revision">A positive revision strictly greater than any locally observed revision of this key.</param>
        /// <param name="cancellationToken">Cancels reading, storing and announcing content.</param>
        /// <returns>The signed publication; it remains locally usable if no remote replicas are reachable.</returns>
        /// <exception cref="ArgumentException">The name, source, revision or content size is invalid.</exception>
        /// <exception cref="IOException">Storage or metadata quotas prevent publication.</exception>
        /// <exception cref="OperationCanceledException">Publication was cancelled.</exception>
        public Task<DHTRecord> PublishAsync(string name, Stream source, long revision = 1, CancellationToken cancellationToken = default)
        {
            return _publisher.PublishAsync(name, source, revision, cancellationToken);
        }

        /// <summary>
        /// Signs and announces a manifest for content whose blocks are already in the content store, from its precomputed
        /// Merkle leaves, whole-file hash and length, without reading the content. Use it to renew or re-sign the
        /// publications of many files after a restart when the application persisted each file's leaves and hash next to a
        /// content store that keeps the blocks, for example on disk. The hash and leaves are signed as given: a wrong hash
        /// fails every download of the key at its final verification, and a missing or altered block is not detected here
        /// but fails the later requests for that block.
        /// </summary>
        /// <param name="name">The case-sensitive name in this identity's key namespace.</param>
        /// <param name="leaves">
        /// The contiguous 32-byte leaf digests of every block in block order at the configured block size, as
        /// <see cref="MerkleTree.AppendLeaf"/> produces them; the buffer is copied and never retained.
        /// </param>
        /// <param name="fileHash">The lowercase SHA-256 of the complete content.</param>
        /// <param name="length">The complete content length in bytes.</param>
        /// <param name="revision">A positive revision strictly greater than any locally observed revision of this key.</param>
        /// <param name="cancellationToken">Cancels registering and announcing content.</param>
        /// <returns>The signed publication; it remains locally usable if no remote replicas are reachable.</returns>
        /// <exception cref="ArgumentException">
        /// The name, revision or hash is invalid, the length exceeds the configured file limit, or the leaves are malformed,
        /// exceed the local leaf quota or do not cover the length at the configured block size.
        /// </exception>
        /// <exception cref="InvalidOperationException">The local Provide capability is disabled.</exception>
        /// <exception cref="IOException">Metadata quotas prevent publication.</exception>
        /// <exception cref="OperationCanceledException">Publication was cancelled.</exception>
        public Task<DHTRecord> PublishAsync(string name, ReadOnlyMemory<byte> leaves, string fileHash, long length, long revision = 1,
            CancellationToken cancellationToken = default)
        {
            return _publisher.PublishAsync(name, leaves, fileHash, length, revision, cancellationToken);
        }

        /// <summary>Publishes another key for already available content without reading or copying the file.</summary>
        /// <param name="name">The new or updated name in this identity's namespace.</param>
        /// <param name="content">A manifest whose exact block geometry is registered locally.</param>
        /// <param name="revision">The new key revision.</param>
        /// <param name="cancellationToken">Cancels announcement.</param>
        /// <returns>The new signed key binding pointing to the same whole-file hash.</returns>
        /// <exception cref="ArgumentException">The revision is invalid or the content is unavailable.</exception>
        /// <exception cref="IOException">The local record quota is full.</exception>
        /// <exception cref="OperationCanceledException">Publication was cancelled.</exception>
        public Task<DHTRecord> PublishAliasAsync(string name, DHTRecord content, long revision = 1, CancellationToken cancellationToken = default)
        {
            return _publisher.PublishAliasAsync(name, content, revision, cancellationToken);
        }

        /// <summary>
        /// Reannounces an unexpired signed record for locally registered content, or replicates any publisher's withdrawal.
        /// </summary>
        /// <param name="record">The existing signed publication or withdrawal; its revision and expiry are preserved.</param>
        /// <param name="cancellationToken">Cancels announcement.</param>
        /// <returns>The number of remote nodes accepting a replica.</returns>
        /// <exception cref="ArgumentException">The content is not registered locally.</exception>
        /// <exception cref="InvalidDataException">The record is expired or below a retained revision.</exception>
        /// <exception cref="OperationCanceledException">Announcement was cancelled.</exception>
        public Task<int> AnnounceAsync(DHTRecord record, CancellationToken cancellationToken = default)
        {
            return _publisher.AnnounceAsync(record, cancellationToken);
        }

        /// <summary>
        /// Serves locally available content under an existing signed publication, typically another publisher's: reads the
        /// stream into the content store, verifies it against the signed length, Merkle root and complete-file hash, registers
        /// it and announces this node as a provider. Use it to resume serving files that outlived the process, for example a
        /// replica's cache directory, without downloading them again.
        /// </summary>
        /// <param name="record">The publisher-signed, unexpired content manifest.</param>
        /// <param name="source">A readable stream positioned at the beginning of the content; remains open.</param>
        /// <param name="cancellationToken">Cancels reading, storing and announcing content.</param>
        /// <returns>The number of remote nodes accepting this node's provider announcement.</returns>
        /// <remarks>Blocks of rejected content may remain in the caller-owned content store.</remarks>
        /// <exception cref="ArgumentNullException">The record is null.</exception>
        /// <exception cref="ArgumentException">The record is a withdrawal or the source is not readable.</exception>
        /// <exception cref="InvalidOperationException">The local Provide capability is disabled.</exception>
        /// <exception cref="InvalidDataException">
        /// The record is expired, exceeds configured limits or is below a retained revision, or the content differs from it.
        /// </exception>
        /// <exception cref="IOException">Storage or metadata quotas prevent registration.</exception>
        /// <exception cref="OperationCanceledException">The import was cancelled.</exception>
        public Task<int> ImportContentAsync(DHTRecord record, Stream source, CancellationToken cancellationToken = default)
        {
            return _publisher.ImportContentAsync(record, source, cancellationToken);
        }

        /// <summary>
        /// Serves locally available content under an existing signed publication, of this node or any publisher, from the
        /// precomputed Merkle leaves of its blocks without reading the content: builds the tree from the leaves, checks it
        /// against the signed block count and Merkle root, registers it and announces this node as a provider. Use it to
        /// resume serving many files after a restart when the application persisted each file's leaves next to a content
        /// store that keeps the blocks, for example on disk. The blocks must already be in the content store under their
        /// leaf identifiers: a missing or altered block is not detected here but fails the later requests for that block.
        /// </summary>
        /// <param name="record">The publisher-signed, unexpired content manifest.</param>
        /// <param name="leaves">
        /// The contiguous 32-byte leaf digests of every block in block order, as <see cref="MerkleTree.AppendLeaf"/>
        /// produces them; the buffer is copied and never retained.
        /// </param>
        /// <param name="cancellationToken">Cancels announcing content.</param>
        /// <returns>The number of remote nodes accepting this node's provider announcement.</returns>
        /// <exception cref="ArgumentNullException">The record is null.</exception>
        /// <exception cref="ArgumentException">The record is a withdrawal, or the leaves are empty or not whole 32-byte digests.</exception>
        /// <exception cref="InvalidOperationException">The local Provide capability is disabled.</exception>
        /// <exception cref="InvalidDataException">
        /// The record is expired, exceeds configured limits or is below a retained revision, or the leaves differ from its
        /// block count or Merkle root.
        /// </exception>
        /// <exception cref="IOException">The metadata quota prevents registration.</exception>
        /// <exception cref="OperationCanceledException">The import was cancelled.</exception>
        public Task<int> ImportContentAsync(DHTRecord record, ReadOnlyMemory<byte> leaves, CancellationToken cancellationToken = default)
        {
            return _publisher.ImportContentAsync(record, leaves, cancellationToken);
        }

        /// <summary>
        /// Withdraws a key in this node's publisher namespace: signs a withdrawal whose revision supersedes every known
        /// revision and replicates it near the key and near the withdrawn file hash. Honest nodes that receive it resolve the
        /// key as withdrawn, drop provider claims and local content that no other publication references, and refuse older
        /// revisions afterwards. Copies already downloaded by others cannot be recalled, and the same content can still be
        /// published under other keys.
        /// </summary>
        /// <param name="name">The case-sensitive name in this identity's key namespace.</param>
        /// <param name="revision">
        /// The withdrawal revision, or zero to use one above every revision known locally and found in the DHT; an explicit
        /// revision must exceed both.
        /// </param>
        /// <param name="cancellationToken">Cancels discovery and replication.</param>
        /// <returns>The signed withdrawal; it remains locally effective even if no remote replica accepts it.</returns>
        /// <exception cref="ArgumentException">The name is invalid, or the explicit revision does not supersede a known revision.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="OperationCanceledException">The withdrawal was cancelled.</exception>
        public Task<DHTRecord> UnpublishAsync(string name, long revision = 0, CancellationToken cancellationToken = default)
        {
            return _publisher.UnpublishAsync(name, revision, cancellationToken);
        }

        /// <summary>
        /// Stops serving a file locally: forgets its block geometry and this node's provider claims, so block requests are
        /// refused and maintenance no longer announces it. Remote provider indexes keep this node's earlier claims until
        /// they expire, and downloaders fail over to other providers. Stored blocks remain in the caller-owned store.
        /// </summary>
        /// <param name="fileHash">The SHA-256 digest of the complete file.</param>
        /// <returns>Whether this node was providing the file.</returns>
        /// <exception cref="ArgumentException">The hash is invalid.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        public bool StopProviding(string fileHash)
        {
            return _publisher.StopProviding(fileHash);
        }

        /// <summary>Resolves a key and downloads its fully verified file to a caller-owned stream.</summary>
        /// <param name="key">The trusted publisher-scoped key.</param>
        /// <param name="destination">A writable stream; remains open and may contain partial bytes on failure.</param>
        /// <param name="expectedFileHash">An optional independently trusted SHA-256 pin.</param>
        /// <param name="cancellationToken">Cancels discovery, downloading and storage.</param>
        /// <returns>The authenticated manifest after all blocks and the whole-file hash match.</returns>
        /// <exception cref="FileNotFoundException">No publication could be found, or the publisher withdrew the key.</exception>
        /// <exception cref="InvalidDataException">The trusted hash or content verification failed.</exception>
        /// <exception cref="IOException">No usable provider or writable destination is available.</exception>
        /// <exception cref="OperationCanceledException">Download was cancelled.</exception>
        public Task<DHTRecord> DownloadAsync(DHTKey key, Stream destination, string? expectedFileHash = null, CancellationToken cancellationToken = default)
        {
            return _downloader.DownloadAsync(key, destination, expectedFileHash, cancellationToken);
        }

        /// <summary>
        /// Downloads verified blocks concurrently from the discovered providers, preferring providers with lower packet loss,
        /// and checks the complete SHA-256 digest.
        /// </summary>
        /// <param name="record">The verified, unexpired publisher manifest.</param>
        /// <param name="destination">A writable stream; use application-managed staging when atomic publication is required.</param>
        /// <param name="expectedFileHash">An optional independent complete-file hash pin.</param>
        /// <param name="cancellationToken">Cancels the complete operation.</param>
        /// <returns>The manifest after complete verification and optional provider announcement.</returns>
        /// <exception cref="InvalidOperationException">The local Download capability is disabled.</exception>
        /// <exception cref="ArgumentException">The record is a withdrawal or the destination is not writable.</exception>
        /// <exception cref="InvalidDataException">Manifest, block, Merkle or whole-file verification failed.</exception>
        /// <exception cref="IOException">No provider supplied a valid block or a stream/store operation failed.</exception>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        public Task<DHTRecord> DownloadAsync(DHTRecord record, Stream destination, string? expectedFileHash = null, CancellationToken cancellationToken = default)
        {
            return _downloader.DownloadAsync(record, destination, expectedFileHash, cancellationToken);
        }

        /// <summary>Downloads and authenticates one block directly or through a chosen Forwarder.</summary>
        /// <param name="record">The trusted signed manifest.</param>
        /// <param name="provider">The final content provider at the endpoints observed for it.</param>
        /// <param name="index">The zero-based block index.</param>
        /// <param name="forwarder">An optional Forwarder; null permits direct access with automatic assisted fallback.</param>
        /// <param name="cancellationToken">Cancels transfer.</param>
        /// <returns>The raw block after exact length, position and Merkle authentication.</returns>
        /// <exception cref="InvalidOperationException">A remote transfer was requested with the local Download capability disabled.</exception>
        /// <exception cref="ArgumentException">The record is a withdrawal.</exception>
        /// <exception cref="ArgumentOutOfRangeException">The index is outside the signed file.</exception>
        /// <exception cref="InvalidDataException">The manifest or returned block is invalid.</exception>
        /// <exception cref="IOException">The provider or Forwarder is unavailable.</exception>
        /// <exception cref="OperationCanceledException">Transfer was cancelled.</exception>
        public Task<ReadOnlyMemory<byte>> ReadBlockAsync(DHTRecord record, DHTPeer provider, int index, DHTPeer? forwarder = null,
            CancellationToken cancellationToken = default)
        {
            return _downloads.ReadBlockAsync(record, provider, index, forwarder, cancellationToken);
        }

        /// <summary>Gets the statistics collected for one peer during this node's lifetime, including its per-route breakdown.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <returns>The snapshot, or null when no transmission to the peer was recorded.</returns>
        public DHTPeerStatistics? GetPeerStatistics(string nodeId)
        {
            return _statistics.GetPeerStatistics(nodeId);
        }

        /// <inheritdoc cref="PeerDiscovery.JoinAsync" />
        internal Task JoinAsync(DHTPeer bootstrap, CancellationToken cancellationToken = default)
        {
            return _discovery.JoinAsync(bootstrap, cancellationToken);
        }

        /// <inheritdoc cref="DirectRouteTable.HasDirectRoute" />
        internal bool HasDirectRoute(string nodeId, DHTTransport transport)
        {
            return _routes.HasDirectRoute(nodeId, transport);
        }

        /// <inheritdoc cref="ContentIndex.LocalRecordsToReannounce" />
        internal List<(DHTRecord Record, long Deadline)> LocalRecordsToReannounce(bool scheduled)
        {
            return _index.LocalRecordsToReannounce(scheduled);
        }

        /// <inheritdoc cref="RecordReannouncer.ReannounceLocalRecordsAsync" />
        internal Task ReannounceLocalRecordsAsync(bool scheduled, CancellationToken cancellationToken)
        {
            return _reannouncer.ReannounceLocalRecordsAsync(scheduled, cancellationToken);
        }

        /// <summary>Lists the endpoints this node listens on, pairing a wildcard listener with its loopback address.</summary>
        /// <returns>At most one endpoint per listener address family with the bound TCP and UDP ports.</returns>
        private List<DHTEndpoint> ListenerEndpoints()
        {
            var result = new List<DHTEndpoint>();
            foreach (var address in _context.Options.ListenAddresses)
            {
                var tcp = _transport.TcpPortFor(address.AddressFamily);
                var udp = _transport.UdpPortFor(address.AddressFamily);
                if (tcp == 0 && udp == 0)
                {
                    continue;
                }
                var local = address;
                if (NetworkScope.IsWildcard(address))
                {
                    local = address.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
                }
                result.Add(new DHTEndpoint(local, tcp, udp));
            }
            return result;
        }

        /// <summary>
        /// Waits for every retained session loop, probe, route keepalive, reachability check and contact announcement after
        /// lifetime cancellation.
        /// </summary>
        /// <returns>Completion after all background assistance work has drained.</returns>
        private Task DrainAssistanceAsync()
        {
            lock (_context.Gate)
            {
                var work = _dialBackService.WorkLocked();
                work.Add(_reachability.WorkLocked);
                work.Add(_reannouncer.ContactAnnouncementLocked);
                work.AddRange(_peers.VerificationWorkLocked());
                work.Add(_keepAlive.Work);
                foreach (var session in _sessions.SessionsLocked())
                {
                    work.Add(session.Work);
                }
                work.AddRange(_punches.WorkLocked());
                return Task.WhenAll(work);
            }
        }
    }
}
