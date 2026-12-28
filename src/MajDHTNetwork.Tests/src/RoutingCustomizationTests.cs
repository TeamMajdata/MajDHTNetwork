#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks the default route selection and the injection of custom routing tables and route selectors.</summary>
    public sealed class RoutingCustomizationTests
    {
        /// <summary>Orders direct routes by most recent observation and transport preference, and dials no private destination.</summary>
        [Fact]
        public void DefaultSelectorOrdersObservedEndpointsMostRecentFirst()
        {
            var endpoints = new[]
            {
                new DHTEndpoint(IPAddress.Parse("192.168.1.2"), 1001, 0),
                new DHTEndpoint(IPAddress.Parse("198.51.100.2"), 1002, 2002),
                new DHTEndpoint(IPAddress.Parse("203.0.113.2"), 0, 2003)
            };
            var peer = new DHTPeer(DHTContact.Create(new DHTIdentity(), DHTCapabilities.Provide, DHTReachability.Public, false, Array.Empty<DHTPeer>(),
                TimeSpan.FromHours(1)), endpoints);
            var routes = new DefaultDHTRouteSelector().SelectDirectRoutes(peer, Context(DHTTransport.Tcp, true));
            Assert.Collection(routes,
                route => AssertRoute(route, "203.0.113.2", 2003, DHTTransport.Udp),
                route => AssertRoute(route, "198.51.100.2", 1002, DHTTransport.Tcp),
                route => AssertRoute(route, "198.51.100.2", 2002, DHTTransport.Udp),
                route => AssertRoute(route, "192.168.1.2", 1001, DHTTransport.Tcp));
            // A private node's observed endpoints are NAT mappings that failed a dial-back, so they are never dialed.
            var hidden = new DHTPeer(DHTContact.Create(new DHTIdentity(), DHTCapabilities.Provide, DHTReachability.Private, false,
                new[] { PublicPeer("203.0.113.10", DHTCapabilities.Traversal) }, TimeSpan.FromHours(1)), endpoints);
            Assert.Empty(new DefaultDHTRouteSelector().SelectDirectRoutes(hidden, Context(DHTTransport.Tcp, true)));
        }

        /// <summary>Lists hints, registered or not, before a bounded number of routed Traversal nodes and skips peers without the capability.</summary>
        [Fact]
        public void DefaultSelectorPrefersHintsAndBoundsRoutedTraversalNodes()
        {
            var registered = PublicPeer("203.0.113.11", DHTCapabilities.Traversal);
            var unregistered = PublicPeer("203.0.113.12", DHTCapabilities.Traversal);
            var destination = PrivatePeer(false, registered, unregistered);
            var routed = new List<DHTPeer>
            {
                PublicPeer("203.0.113.20", DHTCapabilities.Traversal), registered, PublicPeer("203.0.113.21", DHTCapabilities.Download),
                PublicPeer("203.0.113.22", DHTCapabilities.Traversal), PublicPeer("203.0.113.23", DHTCapabilities.Traversal)
            };
            var context = new DHTRouteContext(DHTTransport.Tcp, true, new[] { registered.NodeId }, 2);
            var selector = new DefaultDHTRouteSelector();
            var selected = selector.SelectTraversalNodes(destination, routed, context);
            Assert.Equal(4, selected.Count);
            Assert.Equal(registered.NodeId, selected[0].NodeId);
            Assert.Equal(unregistered.NodeId, selected[1].NodeId);
            // Routed Traversal nodes are drawn in random order from the nearest candidates, so only membership is fixed.
            var routedIds = new HashSet<string> { routed[0].NodeId, routed[3].NodeId, routed[4].NodeId };
            Assert.Contains(selected[2].NodeId, routedIds);
            Assert.Contains(selected[3].NodeId, routedIds);
            Assert.NotEqual(selected[2].NodeId, selected[3].NodeId);
            Assert.Empty(selector.SelectDirectRoutes(destination, context));
        }

        /// <summary>
        /// Selects no Traversal node when punching is disabled or the destination's mapping cannot be punched, unless the local
        /// node is public and the destination can connect to it in reverse.
        /// </summary>
        [Fact]
        public void DefaultSelectorSkipsDestinationsThatCannotBePunched()
        {
            var hint = PublicPeer("203.0.113.11", DHTCapabilities.Traversal);
            var routed = new[] { PublicPeer("203.0.113.20", DHTCapabilities.Traversal) };
            var selector = new DefaultDHTRouteSelector();
            Assert.NotEmpty(selector.SelectTraversalNodes(PrivatePeer(false, hint), routed, Context(DHTTransport.Tcp, true)));
            Assert.Empty(selector.SelectTraversalNodes(PrivatePeer(false, hint), routed, Context(DHTTransport.Tcp, false)));
            Assert.Empty(selector.SelectTraversalNodes(PrivatePeer(true, hint), routed, Context(DHTTransport.Tcp, true)));
            var publicContext = new DHTRouteContext(DHTTransport.Tcp, true, Array.Empty<string>(), 8, publiclyReachable: true);
            Assert.Equal(2, selector.SelectTraversalNodes(PrivatePeer(true, hint), routed, publicContext).Count);
            var disabledContext = new DHTRouteContext(DHTTransport.Tcp, false, Array.Empty<string>(), 8, publiclyReachable: true);
            Assert.Empty(selector.SelectTraversalNodes(PrivatePeer(true, hint), routed, disabledContext));
        }

        /// <summary>Initializes a custom routing table once and filters private peers it returns.</summary>
        /// <returns>Completion after the assertions and node cleanup.</returns>
        [Fact]
        public async Task CustomRoutingTablesAreInitializedOnceAndTheirResultsValidated()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var injected = new DHTPeer(DHTContact.Create(new DHTIdentity(), DHTCapabilities.Provide, DHTReachability.Private, false,
                new[] { PublicPeer("203.0.113.30", DHTCapabilities.Traversal) }, TimeSpan.FromMinutes(30)), Array.Empty<DHTEndpoint>());
            var table = new RecordingRoutingTable(injected);
            await using var node = new MajDHTNode(Options(DHTTransport.Tcp, DHTCapabilities.Download), routingTable: table);
            Assert.Equal(node.NodeId, table.LocalNodeId);
            Assert.Equal(8, table.BucketSize);
            Assert.ThrowsAny<InvalidOperationException>(() => new MajDHTNode(Options(DHTTransport.Tcp, DHTCapabilities.Download), routingTable: table));
            await using var bootstrap = new MajDHTNode(Options(DHTTransport.Tcp, DHTCapabilities.Download));
            await Task.WhenAll(node.StartAsync(token), bootstrap.StartAsync(token));
            await node.JoinAsync(bootstrap.LocalPeer, token);
            Assert.Contains(bootstrap.NodeId, table.Observed);
            var known = Assert.Single(node.KnownPeers);
            Assert.Equal(bootstrap.NodeId, known.NodeId);
        }

        /// <summary>Uses a custom selector that forbids direct access to the provider, so the block arrives over a punched path.</summary>
        /// <returns>Completion after the verified block read.</returns>
        [Fact]
        public async Task CustomRouteSelectorsChooseThePunchedPath()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            await using var traversal = new MajDHTNode(PunchingOptions(DHTCapabilities.Traversal));
            await using var provider = new MajDHTNode(PunchingOptions(DHTCapabilities.Download | DHTCapabilities.Provide));
            await Task.WhenAll(traversal.StartAsync(token), provider.StartAsync(token));
            var selector = new PunchOnlySelector(provider.NodeId, traversal.LocalPeer);
            await using var client = new MajDHTNode(PunchingOptions(DHTCapabilities.Download), routeSelector: selector);
            await client.StartAsync(token);
            await provider.JoinAsync(traversal.LocalPeer, token);
            await client.JoinAsync(traversal.LocalPeer, token);
            var content = Crypto.Random(4000);
            using var source = new MemoryStream(content);
            var record = await provider.PublishAsync("custom/route", source, cancellationToken: token);
            var block = await client.ReadBlockAsync(record, provider.LocalPeer, 0, cancellationToken: token);
            Assert.True(BytesEqual(content, block), "The path punched through the selected Traversal node must deliver the verified block.");
            Assert.True(selector.TraversalSelections > 0, "The selector must have chosen the punched path.");
        }

        /// <summary>Checks one direct route.</summary>
        /// <param name="route">The route.</param>
        /// <param name="address">The expected address.</param>
        /// <param name="port">The expected port.</param>
        /// <param name="transport">The expected transport.</param>
        private static void AssertRoute(DHTDirectRoute route, string address, int port, DHTTransport transport)
        {
            Assert.Equal(IPAddress.Parse(address), route.Endpoint.Address);
            Assert.Equal(port, route.Endpoint.Port);
            Assert.Equal(transport, route.Transport);
        }

        /// <summary>Creates a routing context without registrations.</summary>
        /// <param name="preferred">The preferred transport.</param>
        /// <param name="traversal">Whether NAT traversal is enabled.</param>
        /// <returns>The context.</returns>
        private static DHTRouteContext Context(DHTTransport preferred, bool traversal)
        {
            return new DHTRouteContext(preferred, traversal, Array.Empty<string>(), 8);
        }

        /// <summary>Creates fast TCP-only options with NAT traversal enabled.</summary>
        /// <param name="capabilities">The advertised services.</param>
        /// <returns>Independent node options.</returns>
        private static DHTNodeOptions PunchingOptions(DHTCapabilities capabilities)
        {
            var options = Options(DHTTransport.Tcp, capabilities);
            options.EnableNatTraversal = true;
            options.NatPollInterval = TimeSpan.FromMilliseconds(75);
            return options;
        }

        /// <summary>Creates a private provider without observed endpoints.</summary>
        /// <param name="endpointDependentMapping">Whether the provider reports a mapping that cannot be punched.</param>
        /// <param name="hints">The hinted Traversal nodes.</param>
        /// <returns>The provider.</returns>
        private static DHTPeer PrivatePeer(bool endpointDependentMapping, params DHTPeer[] hints)
        {
            return new DHTPeer(DHTContact.Create(new DHTIdentity(), DHTCapabilities.Provide, DHTReachability.Private, endpointDependentMapping, hints,
                TimeSpan.FromHours(1)), Array.Empty<DHTEndpoint>());
        }

        /// <summary>Creates a public peer observed at one TCP endpoint.</summary>
        /// <param name="address">The observed address.</param>
        /// <param name="capabilities">The advertised capabilities.</param>
        /// <returns>The peer.</returns>
        private static DHTPeer PublicPeer(string address, DHTCapabilities capabilities)
        {
            return new DHTPeer(DHTContact.Create(new DHTIdentity(), capabilities, DHTReachability.Public, false, Array.Empty<DHTPeer>(),
                TimeSpan.FromHours(2)), new[] { new DHTEndpoint(IPAddress.Parse(address), 42000, 0) });
        }

        /// <summary>Wraps the default table, records its use and injects a private peer into every query result.</summary>
        private sealed class RecordingRoutingTable : IDHTRoutingTable
        {
            /// <summary>The wrapped default table.</summary>
            private readonly KademliaDHTRoutingTable _inner = new KademliaDHTRoutingTable();
            /// <summary>The peer the node must filter out.</summary>
            private readonly DHTPeer _injected;
            /// <summary>Protects the recorded identifiers.</summary>
            private readonly object _gate = new object();
            /// <summary>The observed node identifiers.</summary>
            private readonly List<string> _observed = new List<string>();

            /// <summary>Gets the identifier passed to <see cref="Initialize"/>.</summary>
            internal string? LocalNodeId { get; private set; }
            /// <summary>Gets the bucket size passed to <see cref="Initialize"/>.</summary>
            internal int BucketSize { get; private set; }
            /// <summary>Gets a snapshot of the observed node identifiers.</summary>
            internal List<string> Observed
            {
                get
                {
                    lock (_gate)
                    {
                        return new List<string>(_observed);
                    }
                }
            }

            /// <summary>Creates a recording table.</summary>
            /// <param name="injected">The private peer injected into results.</param>
            internal RecordingRoutingTable(DHTPeer injected)
            {
                _injected = injected;
            }

            /// <inheritdoc />
            public void Initialize(string localNodeId, int bucketSize)
            {
                _inner.Initialize(localNodeId, bucketSize);
                LocalNodeId = localNodeId;
                BucketSize = bucketSize;
            }

            /// <inheritdoc />
            public void Observe(DHTContact contact, DHTEndpoint? observed)
            {
                lock (_gate)
                {
                    _observed.Add(contact.NodeId);
                }
                _inner.Observe(contact, observed);
            }

            /// <inheritdoc />
            public void ReportFailure(string nodeId)
            {
                _inner.ReportFailure(nodeId);
            }

            /// <inheritdoc />
            public void Remove(string nodeId)
            {
                _inner.Remove(nodeId);
            }

            /// <inheritdoc />
            public IReadOnlyList<DHTPeer> Closest(string routingId, int count)
            {
                var result = new List<DHTPeer> { _injected };
                result.AddRange(_inner.Closest(routingId, count));
                return result;
            }
        }

        /// <summary>Forbids direct access to one node and punches to it through one Traversal node, recording its use.</summary>
        private sealed class PunchOnlySelector : IDHTRouteSelector
        {
            /// <summary>The default behavior for every other destination.</summary>
            private readonly DefaultDHTRouteSelector _default = new DefaultDHTRouteSelector();
            /// <summary>The destination that must be punched.</summary>
            private readonly string _punchedNodeId;
            /// <summary>The Traversal node to use.</summary>
            private readonly DHTPeer _traversal;
            /// <summary>The number of Traversal node selections for the punched destination.</summary>
            private int _traversalSelections;

            /// <summary>Gets the number of Traversal node selections for the punched destination.</summary>
            internal int TraversalSelections => Volatile.Read(ref _traversalSelections);

            /// <summary>Creates the selector.</summary>
            /// <param name="punchedNodeId">The destination that must be punched.</param>
            /// <param name="traversal">The Traversal node to use.</param>
            internal PunchOnlySelector(string punchedNodeId, DHTPeer traversal)
            {
                _punchedNodeId = punchedNodeId;
                _traversal = traversal;
            }

            /// <inheritdoc />
            public IReadOnlyList<DHTDirectRoute> SelectDirectRoutes(DHTPeer destination, DHTRouteContext context)
            {
                return destination.NodeId == _punchedNodeId ? Array.Empty<DHTDirectRoute>() : _default.SelectDirectRoutes(destination, context);
            }

            /// <inheritdoc />
            public IReadOnlyList<DHTPeer> SelectTraversalNodes(DHTPeer destination, IReadOnlyList<DHTPeer> knownTraversalNodes, DHTRouteContext context)
            {
                if (destination.NodeId != _punchedNodeId)
                {
                    return _default.SelectTraversalNodes(destination, knownTraversalNodes, context);
                }
                Interlocked.Increment(ref _traversalSelections);
                // The unusable first entry checks that the node skips peers that cannot introduce the destination.
                return new[] { destination, _traversal };
            }
        }
    }
}
