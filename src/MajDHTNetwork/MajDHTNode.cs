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
    /// <summary>Runs one authenticated DHT participant. All nodes are alike: each finds, provides and downloads content and introduces other nodes.</summary>
    public sealed class MajDHTNode : IDisposable, IAsyncDisposable
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The transmission statistics of contacted peers.</summary>
        private readonly PeerStatisticsStore _statistics;
        /// <summary>The sessions this node keeps with Traversal nodes.</summary>
        private readonly AssistantSessionTable _sessions;
        /// <summary>The authenticated punched routes.</summary>
        private readonly DirectRouteTable _routes;
        /// <summary>The signed local contact.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The content this node serves.</summary>
        private readonly LocalContentTable _contents;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The keepalive of punched routes.</summary>
        private readonly RouteKeepAlive _keepAlive;
        /// <summary>The active direct introductions.</summary>
        private readonly PunchSessions _punches;
        /// <summary>The registrations with Traversal nodes.</summary>
        private readonly AssistantClient _assistants;
        /// <summary>The negotiation of direct paths through a Traversal node.</summary>
        private readonly PunchCoordinator _punching;
        /// <summary>The bootstrap and iterative lookups.</summary>
        private readonly PeerDiscovery _discovery;
        /// <summary>The announcement of served content.</summary>
        private readonly ContentAnnouncer _announcer;
        /// <summary>The renewal of local announcements.</summary>
        private readonly ContentReannouncer _reannouncer;
        /// <summary>Publishes, imports and stops providing local content.</summary>
        private readonly ContentPublisher _publisher;
        /// <summary>The requests for manifests and served blocks.</summary>
        private readonly SwarmClient _swarm;
        /// <summary>The requests that may outlive the operation that sent them.</summary>
        private readonly DetachedWork _detached;
        /// <summary>The messages that this node left a swarm.</summary>
        private readonly SwarmDeparture _departure;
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

        /// <summary>Gets a snapshot of the statistics of every peer contacted during this node's lifetime.</summary>
        public IReadOnlyList<DHTPeerStatistics> PeerStatistics => _statistics.PeerStatistics;

        /// <inheritdoc cref="ContentAnnouncer.Announcements" />
        internal AnnouncementGate Announcements => _announcer.Announcements;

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
        /// to refuse such requests.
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
            _contact = new LocalContactState(_context, _sessions, () => _reannouncer!.ScheduleContactAnnouncementLocked());
            var link = new PeerLink(_context, _transport, _contact, new PeerExchange(_context, _transport, _statistics), _statistics);
            var hosted = new HostedRegistry(_context);
            var quota = new ProbeQuota(_context, ProbeQuota.DefaultWindow);
            var store = contentStore ?? new MemoryDHTContentStore();
            var routing = routingTable ?? new KademliaDHTRoutingTable();
            routing.Initialize(NodeId, settings.BucketSize);
            _peers = new PeerDirectory(link, quota, routing);
            var swarms = new SwarmRecords(_context);
            _contents = new LocalContentTable(_context);
            _punches = new PunchSessions(link, hosted, _routes);
            _keepAlive = new RouteKeepAlive(link, _routes);
            var requester = new AssistantRequester(link, _peers);
            var hello = new HelloClient(link, _peers);
            _assistants = new AssistantClient(link, _sessions, requester, _punches, _peers);
            _punching = new PunchCoordinator(_context, requester, _assistants, _punches);
            var planner = new RoutePlanner(link, _sessions, routeSelector ?? new DefaultDHTRouteSelector());
            var slots = new LookupSlots(settings);
            var direct = new DirectExchanger(link, hosted, _routes, planner, slots);
            var requests = new RequestClient(link, _peers, planner, direct, _punching,
                new TraversalResolver(_context, _sessions, _peers, hello));
            _discovery = new PeerDiscovery(_context, hello, _peers, swarms.Announced, _assistants, requests, slots);
            _snapshots = new RoutingSnapshots(_context, _peers, _discovery, _assistants, hello);
            _announcer = new ContentAnnouncer(_context, _contents, _discovery, requests);
            _reannouncer = new ContentReannouncer(_context, _contents, _announcer);
            _detached = new DetachedWork(_context);
            _departure = new SwarmDeparture(_context, _contents, swarms.Recent, requests, _detached);
            _publisher = new ContentPublisher(_context, _contents, _announcer, store, _departure);
            _swarm = new SwarmClient(_context, _contents, _discovery, requests, swarms.Recent, _detached);
            var blocks = new LocalBlockReader(_context, _contents, store, contentFallback);
            _downloads = new BlockDownloader(link, requests, _contents, blocks, store);
            _downloader = new ContentDownloader(link, _contents, _announcer, new SwarmLink(_discovery, _swarm, _downloads, _detached, _departure));
            var traversal = new TraversalService(_context, hosted, _punches);
            var content = new ContentService(link, _peers, swarms, _contents, blocks);
            _dispatcher = new RequestDispatcher(link, _peers, content, traversal);
            var refresher = new BucketRefresher(_context, _peers, _discovery);
            _maintenance = new NodeMaintenance(_context, _contact, swarms, _discovery, refresher, _reannouncer, _assistants);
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

        /// <summary>
        /// Stops listeners, cancels pending node work and drains incoming handlers. Before that, the node tells peers it recently
        /// exchanged blocks of the same content with that it leaves, and waits for them for at most one second.
        /// </summary>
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
                if (_context.IsRunning)
                {
                    await _departure.LeaveAllAsync().ConfigureAwait(false);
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
        /// for introductions when NAT traversal is enabled, and then discovers this node's neighbors through it.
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

        /// <summary>Finds peers that announced content.</summary>
        /// <param name="infoHash">The lowercase infohash.</param>
        /// <param name="cancellationToken">Cancels the lookup.</param>
        /// <returns>
        /// The other peers of the swarm in random order, each at the endpoints observed for it. Any node can announce any
        /// infohash, so a listed peer does not necessarily serve the content.
        /// </returns>
        /// <exception cref="ArgumentException">The infohash is invalid.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="OperationCanceledException">The lookup was cancelled.</exception>
        public Task<IReadOnlyList<DHTPeer>> FindPeersAsync(string infoHash, CancellationToken cancellationToken = default)
        {
            return _discovery.FindPeersAsync(infoHash, cancellationToken);
        }

        /// <summary>Gets the manifest of content, from this node if it serves the content and otherwise from its swarm.</summary>
        /// <param name="infoHash">The lowercase infohash obtained through a trusted application channel.</param>
        /// <param name="cancellationToken">Cancels the lookup and the requests.</param>
        /// <returns>The manifest, authenticated by the infohash, or null when no reachable peer returned it.</returns>
        /// <exception cref="ArgumentException">The infohash is invalid.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        public Task<DHTManifest?> GetManifestAsync(string infoHash, CancellationToken cancellationToken = default)
        {
            return _swarm.GetManifestAsync(infoHash, cancellationToken);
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
        /// signed contacts, admits every node that still answers under its saved identity, registers with the first
        /// answering nodes when NAT traversal is enabled, and then discovers this node's current neighbors.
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
        /// <exception cref="ArgumentException">The peer is expired, local or has no observed endpoint.</exception>
        /// <exception cref="InvalidOperationException">The node is not running or traversal is disabled.</exception>
        /// <exception cref="IOException">No common transport could register or the Traversal node limit was reached.</exception>
        /// <exception cref="OperationCanceledException">Registration was cancelled.</exception>
        public Task RegisterTraversalAsync(DHTPeer traversal, CancellationToken cancellationToken = default)
        {
            return _assistants.RegisterTraversalAsync(traversal, cancellationToken);
        }

        /// <summary>Asks a Traversal node to introduce this node and a peer, probes simultaneously, and retains an authenticated direct route. When this node can be reached from outside, a peer behind an endpoint-dependent mapping can instead connect to it in reverse. This node registers for the introduction itself and needs no maintained registration.</summary>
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

        /// <summary>
        /// Reads a caller-owned stream into the content store, serves it and announces this node as a peer of its swarm. The
        /// same bytes at the same block size always have the same infohash, whichever node publishes them.
        /// </summary>
        /// <param name="source">A readable stream positioned at the beginning of the intended content; remains open.</param>
        /// <param name="cancellationToken">Cancels reading, storing and announcing content.</param>
        /// <returns>
        /// The manifest, whose infohash downloaders need through a trusted channel; the content is served even if no remote
        /// node accepted the announcement.
        /// </returns>
        /// <exception cref="ArgumentException">The source is not readable, or the content exceeds the configured limits.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="IOException">Storage failed or the metadata quota is full.</exception>
        /// <exception cref="OperationCanceledException">Publication was cancelled.</exception>
        public Task<DHTManifest> PublishAsync(Stream source, CancellationToken cancellationToken = default)
        {
            return _publisher.PublishAsync(source, cancellationToken);
        }

        /// <summary>
        /// Serves and announces content whose blocks are already in the content store from its precomputed Merkle leaves,
        /// without reading the content. Use it to resume serving many files after a restart when the application persisted each
        /// manifest and its leaves next to a content store that keeps the blocks, for example on disk. A missing or altered
        /// block is not detected here but fails the later requests for that block.
        /// </summary>
        /// <param name="manifest">The manifest.</param>
        /// <param name="leaves">
        /// The contiguous 32-byte leaf digests of every block in block order, as <see cref="MerkleTree.AppendLeaf"/>
        /// produces them; the buffer is copied and never retained.
        /// </param>
        /// <param name="cancellationToken">Cancels announcing content.</param>
        /// <returns>The number of remote nodes that listed this node as a peer.</returns>
        /// <exception cref="ArgumentNullException">The manifest is null.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="InvalidDataException">The manifest exceeds configured limits or the leaves differ from it.</exception>
        /// <exception cref="IOException">The metadata quota is full.</exception>
        /// <exception cref="OperationCanceledException">Publication was cancelled.</exception>
        public Task<int> PublishAsync(DHTManifest manifest, ReadOnlyMemory<byte> leaves, CancellationToken cancellationToken = default)
        {
            return _publisher.PublishAsync(manifest, leaves, cancellationToken);
        }

        /// <summary>
        /// Serves locally available content under a known manifest: reads the stream into the content store, verifies it against
        /// the manifest and announces this node as a peer of the swarm. Use it to resume serving files that outlived the
        /// process, for example a cache directory, without downloading them again.
        /// </summary>
        /// <param name="manifest">The manifest the content must match.</param>
        /// <param name="source">A readable stream positioned at the beginning of the content; remains open.</param>
        /// <param name="cancellationToken">Cancels reading, storing and announcing content.</param>
        /// <returns>The number of remote nodes that listed this node as a peer.</returns>
        /// <remarks>Blocks of rejected content may remain in the caller-owned content store.</remarks>
        /// <exception cref="ArgumentNullException">The manifest is null.</exception>
        /// <exception cref="ArgumentException">The source is not readable.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="InvalidDataException">The manifest exceeds configured limits or the content differs from it.</exception>
        /// <exception cref="IOException">Storage failed or the metadata quota is full.</exception>
        /// <exception cref="OperationCanceledException">The import was cancelled.</exception>
        public Task<int> ImportContentAsync(DHTManifest manifest, Stream source, CancellationToken cancellationToken = default)
        {
            return _publisher.ImportContentAsync(manifest, source, cancellationToken);
        }

        /// <summary>Announces served content again at once; maintenance does so on its own every <see cref="DHTNodeOptions.RepublishInterval"/>.</summary>
        /// <param name="infoHash">The infohash of content this node serves.</param>
        /// <param name="cancellationToken">Cancels the announcement.</param>
        /// <returns>The number of remote nodes that listed this node as a peer.</returns>
        /// <exception cref="ArgumentException">The infohash is invalid or this node does not serve the content.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="OperationCanceledException">The announcement was cancelled.</exception>
        public Task<int> AnnounceAsync(string infoHash, CancellationToken cancellationToken = default)
        {
            return _publisher.AnnounceAsync(infoHash, cancellationToken);
        }

        /// <summary>
        /// Stops serving content: requests for it are refused, maintenance no longer announces it, and the peers that recently
        /// asked for its blocks are told in the background. Other nodes forget this node's announcement within an hour, and
        /// downloaders turn to other peers meanwhile. Stored blocks remain in the caller-owned store.
        /// </summary>
        /// <param name="infoHash">The lowercase infohash.</param>
        /// <returns>Whether this node was serving the content.</returns>
        /// <exception cref="ArgumentException">The infohash is invalid.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        public bool StopProviding(string infoHash)
        {
            return _publisher.StopProviding(infoHash);
        }

        /// <summary>
        /// Downloads content from its swarm to a caller-owned stream, verifying every block against the infohash and requesting
        /// the blocks that the fewest peers have first. This node joins the swarm when the download starts and serves every
        /// block to others as soon as it is verified; it stops doing so if the download fails.
        /// </summary>
        /// <param name="infoHash">The lowercase infohash obtained through a trusted application channel.</param>
        /// <param name="destination">
        /// A writable and seekable stream, which receives the content at its current position. It remains open, and after a
        /// failure it may contain some of the blocks.
        /// </param>
        /// <param name="cancellationToken">Cancels discovery, downloading and storage.</param>
        /// <returns>The manifest after all blocks were verified and written.</returns>
        /// <exception cref="ArgumentException">The infohash is invalid, or the destination is not writable and seekable.</exception>
        /// <exception cref="InvalidOperationException">The node is not running, or it is already downloading the content.</exception>
        /// <exception cref="InvalidDataException">The content exceeds the configured limits.</exception>
        /// <exception cref="IOException">
        /// No peer supplied a valid manifest, no missing block arrived for <see cref="DHTNodeOptions.DownloadStallTimeout"/>, or
        /// the stream or store failed.
        /// </exception>
        /// <exception cref="OperationCanceledException">The download was cancelled.</exception>
        public Task<DHTManifest> DownloadAsync(string infoHash, Stream destination, CancellationToken cancellationToken = default)
        {
            return _downloader.DownloadAsync(infoHash, destination, cancellationToken);
        }

        /// <summary>
        /// Starts a download like <see cref="DownloadAsync"/> in the background, optionally continuing an interrupted one: the
        /// blocks recorded in its state are read back from the destination and verified, and only blocks that are missing or
        /// changed are requested.
        /// </summary>
        /// <param name="infoHash">The lowercase infohash obtained through a trusted application channel.</param>
        /// <param name="destination">
        /// A writable and seekable stream, which receives the content at its current position. To resume, it must be readable as
        /// well, contain what the interrupted download wrote and be at the position at which that download started. It must
        /// remain open until the download ended.
        /// </param>
        /// <param name="resumeState">The state from <see cref="DHTDownload.ExportStateAsync"/>, or null for a new download.</param>
        /// <param name="initialPeers">
        /// Up to sixteen endpoints of nodes that may serve the content, or null. The download contacts them while it looks for the
        /// swarm in the DHT, and again from time to time as long as they do not take part. One that answers is enough, even if
        /// this node knows no other node, because the peers of a swarm introduce each other. A state supplies further endpoints,
        /// those of the peers that answered the interrupted download.
        /// </param>
        /// <returns>The running download, which the caller disposes.</returns>
        /// <exception cref="ArgumentException">
        /// The infohash is invalid, the destination is not writable and seekable or, when resuming, not readable, there are too many
        /// initial peers, or one of them has no unicast address or no port.
        /// </exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="InvalidDataException">The state is damaged or belongs to other content.</exception>
        public DHTDownload StartDownload(string infoHash, Stream destination, byte[]? resumeState = null,
            IReadOnlyList<IPEndPoint>? initialPeers = null)
        {
            return _downloader.Start(new DownloadRequest(infoHash, destination, resumeState, initialPeers), CancellationToken.None);
        }

        /// <summary>Downloads and authenticates one block directly or over a punched path.</summary>
        /// <param name="manifest">The trusted manifest.</param>
        /// <param name="provider">The peer that serves the content, at the endpoints observed for it.</param>
        /// <param name="index">The zero-based block index.</param>
        /// <param name="cancellationToken">Cancels transfer.</param>
        /// <returns>The raw block after exact length, position and Merkle authentication.</returns>
        /// <exception cref="ArgumentNullException">The manifest or peer is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">The index is outside the content.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="InvalidDataException">The returned block is invalid.</exception>
        /// <exception cref="IOException">The peer is unavailable or does not serve the block.</exception>
        /// <exception cref="OperationCanceledException">Transfer was cancelled.</exception>
        public Task<ReadOnlyMemory<byte>> ReadBlockAsync(DHTManifest manifest, DHTPeer provider, int index, CancellationToken cancellationToken = default)
        {
            return _downloads.ReadBlockAsync(manifest, provider, index, cancellationToken);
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

        /// <inheritdoc cref="LocalContentTable.ContentToReannounce" />
        internal List<(string InfoHash, long Deadline)> ContentToReannounce(bool scheduled)
        {
            return _contents.ContentToReannounce(scheduled);
        }

        /// <inheritdoc cref="SwarmClient.HaveAsync" />
        internal Task<HaveResponse> HaveAsync(DHTPeer peer, HaveRequest request, CancellationToken cancellationToken)
        {
            return _swarm.HaveAsync(peer, request, cancellationToken);
        }

        /// <inheritdoc cref="ContentReannouncer.ReannounceAsync" />
        internal Task ReannounceAsync(bool scheduled, CancellationToken cancellationToken)
        {
            return _reannouncer.ReannounceAsync(scheduled, cancellationToken);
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
        /// Waits for every retained session loop, probe, route keepalive and contact announcement after
        /// lifetime cancellation.
        /// </summary>
        /// <returns>Completion after all background assistance work has drained.</returns>
        private Task DrainAssistanceAsync()
        {
            lock (_context.Gate)
            {
                var work = _sessions.WorkLocked();
                work.Add(_reannouncer.ContactAnnouncementLocked);
                work.AddRange(_peers.VerificationWorkLocked());
                work.AddRange(_discovery.WorkLocked());
                work.AddRange(_detached.WorkLocked());
                work.Add(_keepAlive.Work);
                work.AddRange(_punches.WorkLocked());
                return Task.WhenAll(work);
            }
        }
    }
}
