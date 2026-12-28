using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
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
    public sealed partial class MajDHTNode : IDisposable, IAsyncDisposable
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The transmission statistics of contacted peers.</summary>
        private readonly PeerStatisticsStore _statistics;
        /// <summary>The replies retained to answer repeated requests.</summary>
        private readonly ReplayCache _replays;
        /// <summary>The sliding-window quotas of work done on behalf of peers.</summary>
        private readonly ProbeQuota _quota;
        /// <summary>The registrations and forwarding sessions other nodes hold with this node.</summary>
        private readonly HostedRegistry _hosted;
        /// <summary>The sessions this node keeps with Traversal nodes and Forwarders.</summary>
        private readonly AssistantSessionTable _sessions;
        /// <summary>The authenticated punched routes.</summary>
        private readonly DirectRouteTable _routes;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The authenticated exchange with one peer endpoint.</summary>
        private readonly PeerExchange _exchange;
        /// <summary>The signed records, provider claims and local content trees.</summary>
        private readonly ContentIndex _index;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The keepalive of punched routes.</summary>
        private readonly RouteKeepAlive _keepAlive;
        /// <summary>The active direct introductions.</summary>
        private readonly PunchSessions _punches;
        /// <summary>The reader of locally stored blocks.</summary>
        private readonly LocalBlockReader _blocks;
        /// <summary>The dial-back checks of this node's public reachability.</summary>
        private readonly ReachabilityChecker _reachability;
        /// <summary>The registrations with Traversal nodes and Forwarders.</summary>
        private readonly AssistantClient _assistants;
        /// <summary>The negotiation of direct paths through a Traversal node.</summary>
        private readonly PunchCoordinator _punching;
        /// <summary>The authenticated requests to peers.</summary>
        private readonly RequestClient _requests;
        /// <summary>The caller-owned content store.</summary>
        private readonly IDHTContentStore _store;
        /// <summary>Serializes start and stop operations.</summary>
        private readonly SemaphoreSlim _lifecycle = new SemaphoreSlim(1, 1);
        /// <summary>Serializes local publication revisions and tree registration.</summary>
        private readonly SemaphoreSlim _publishing = new SemaphoreSlim(1, 1);
        /// <summary>
        /// Bounds the record replications in flight to <see cref="MaxConcurrentReplications"/>, so many publications, imports
        /// and maintenance announcements at once stay within the outgoing exchange budget of
        /// <see cref="DHTNodeOptions.MaxConcurrentRequests"/> instead of failing requests and evicting routing contacts, and
        /// lets maintenance reannouncements yield their share of it to publications.
        /// </summary>
        private readonly ReplicationGate _replications;
        /// <summary>The owned socket listeners and exchange implementation.</summary>
        private readonly SocketTransport _transport;
        /// <summary>The maintenance loop task.</summary>
        private Task _maintenance = Task.CompletedTask;
        /// <summary>
        /// The reannouncement pass that the maintenance loop started last; only that loop reads or replaces it, and it starts
        /// no other pass while this one runs.
        /// </summary>
        private Task _reannouncement = Task.CompletedTask;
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
            _replays = new ReplayCache(_context);
            _quota = new ProbeQuota(_context, ProbeQuota.DefaultWindow);
            _hosted = new HostedRegistry(_context);
            _sessions = new AssistantSessionTable(_context);
            _routes = new DirectRouteTable(_context);
            _transport = new SocketTransport(settings, HandleAsync, settings.Logger);
            _contact = new LocalContactState(_context, _sessions, ScheduleContactAnnouncementLocked,
                () => _reachability!.TriggerReachabilityCheck());
            _exchange = new PeerExchange(_context, _transport, _statistics);
            _store = contentStore ?? new MemoryDHTContentStore();
            _index = new ContentIndex(_context, _contact);
            var link = new PeerLink(_context, _transport, _contact, _exchange, _statistics);
            var routing = routingTable ?? new KademliaDHTRoutingTable();
            routing.Initialize(NodeId, settings.BucketSize);
            _peers = new PeerDirectory(link, _hosted, _quota, routing);
            var planner = new RoutePlanner(link, _sessions, _peers, routeSelector ?? new DefaultDHTRouteSelector());
            _keepAlive = new RouteKeepAlive(link, _routes);
            _punches = new PunchSessions(link, _hosted, _routes);
            _blocks = new LocalBlockReader(_context, _index, _store, contentFallback);
            var requester = new AssistantRequester(link, _peers);
            _reachability = new ReachabilityChecker(link, _sessions, requester);
            _assistants = new AssistantClient(link, _sessions, requester, _punches, _reachability);
            _punching = new PunchCoordinator(_context, requester, _assistants, _punches);
            var direct = new DirectExchanger(link, _hosted, _routes, planner);
            _requests = new RequestClient(link, _peers, planner, direct, _punching);
            _replications = new ReplicationGate(MaxConcurrentReplications, PublicationQuietPeriod);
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
                _maintenance = MaintainAsync();
                _keepAlive.StartRouteKeepAlive();
                if (_context.Options.BootstrapEndpoints.Count != 0)
                {
                    _bootstrap = BootstrapInBackgroundAsync();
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
                await _maintenance.ConfigureAwait(false);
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

        /// <summary>Applies an asynchronous operation to every item in order, keeping at most a given number in flight.</summary>
        /// <typeparam name="T">The item type.</typeparam>
        /// <param name="items">The items.</param>
        /// <param name="parallelism">The maximum operations in flight, at least one.</param>
        /// <param name="operation">The operation applied to one item; it must handle the failures it wants to tolerate.</param>
        /// <returns>Completion after every operation ended; an escaping failure propagates once the other workers ended.</returns>
        private static async Task ForEachAsync<T>(IReadOnlyList<T> items, int parallelism, Func<T, Task> operation)
        {
            var next = -1;
            var workers = new Task[Math.Min(Math.Max(1, parallelism), items.Count)];
            for (var index = 0; index < workers.Length; index++)
            {
                workers[index] = RunAsync();
            }
            await Task.WhenAll(workers).ConfigureAwait(false);

            async Task RunAsync()
            {
                while (true)
                {
                    var index = Interlocked.Increment(ref next);
                    if (index >= items.Count)
                    {
                        return;
                    }
                    await operation(items[index]).ConfigureAwait(false);
                }
            }
        }
    }
}
