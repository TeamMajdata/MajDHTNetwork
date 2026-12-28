#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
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
        /// <summary>Orders direct routes by most recent observation and transport preference.</summary>
        [Fact]
        public void DefaultSelectorOrdersObservedEndpointsMostRecentFirst()
        {
            var endpoints = new[]
            {
                new DHTEndpoint(IPAddress.Parse("192.168.1.2"), 1001, 0),
                new DHTEndpoint(IPAddress.Parse("198.51.100.2"), 1002, 2002),
                new DHTEndpoint(IPAddress.Parse("203.0.113.2"), 0, 2003)
            };
            var peer = new DHTPeer(DHTContact.Create(new DHTIdentity(), Array.Empty<DHTTraversalNode>(),
                TimeSpan.FromHours(1)), endpoints);
            var routes = new DefaultDHTRouteSelector().SelectDirectRoutes(peer, Context(DHTTransport.Tcp, true));
            Assert.Collection(routes,
                route => AssertRoute(route, "203.0.113.2", 2003, DHTTransport.Udp),
                route => AssertRoute(route, "198.51.100.2", 1002, DHTTransport.Tcp),
                route => AssertRoute(route, "198.51.100.2", 2002, DHTTransport.Udp),
                route => AssertRoute(route, "192.168.1.2", 1001, DHTTransport.Tcp));
        }

        /// <summary>Lists the hints before the other Traversal nodes this node is registered with, and nothing while punching is disabled.</summary>
        [Fact]
        public void DefaultSelectorPrefersHintsToOwnRegistrations()
        {
            var shared = Traversal("203.0.113.11");
            var hinted = Traversal("203.0.113.12");
            var registered = Traversal("203.0.113.20");
            var destination = new DHTPeer(DHTContact.Create(new DHTIdentity(), new[] { shared, hinted }), Array.Empty<DHTEndpoint>());
            var itself = new DHTTraversalNode(destination.NodeId, registered.Endpoints);
            var registrations = new[] { registered, shared, itself };
            var selector = new DefaultDHTRouteSelector();
            var selected = selector.SelectTraversalNodes(destination, registrations, Context(DHTTransport.Tcp, true));
            Assert.Equal(new[] { shared.NodeId, hinted.NodeId, registered.NodeId }, selected.Select(traversal => traversal.NodeId));
            Assert.Empty(selector.SelectTraversalNodes(destination, registrations, Context(DHTTransport.Tcp, false)));
        }

        /// <summary>Initializes a custom routing table once and filters the local node when the table returns it.</summary>
        /// <returns>Completion after the assertions and node cleanup.</returns>
        [Fact]
        public async Task CustomRoutingTablesAreInitializedOnceAndTheirResultsValidated()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var identity = new DHTIdentity();
            var table = new RecordingRoutingTable(DHTPeer.Create(identity, IPAddress.Parse("203.0.113.30"), 1, 0));
            await using var node = new MajDHTNode(Options(DHTTransport.Tcp), identity, routingTable: table);
            Assert.Equal(node.NodeId, table.LocalNodeId);
            Assert.Equal(8, table.BucketSize);
            Assert.ThrowsAny<InvalidOperationException>(() => new MajDHTNode(Options(DHTTransport.Tcp), routingTable: table));
            await using var bootstrap = new MajDHTNode(Options(DHTTransport.Tcp));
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
            await using var traversal = new MajDHTNode(PunchingOptions());
            await using var provider = new MajDHTNode(PunchingOptions());
            await Task.WhenAll(traversal.StartAsync(token), provider.StartAsync(token));
            var selector = new PunchOnlySelector(provider.NodeId, DHTTraversalNode.FromPeer(traversal.LocalPeer)!);
            await using var client = new MajDHTNode(PunchingOptions(), routeSelector: selector);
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

        /// <summary>Creates a routing context without statistics.</summary>
        /// <param name="preferred">The preferred transport.</param>
        /// <param name="traversal">Whether NAT traversal is enabled.</param>
        /// <returns>The context.</returns>
        private static DHTRouteContext Context(DHTTransport preferred, bool traversal)
        {
            return new DHTRouteContext(preferred, traversal);
        }

        /// <summary>Creates fast TCP-only options with NAT traversal enabled.</summary>
        /// <returns>Independent node options.</returns>
        private static DHTNodeOptions PunchingOptions()
        {
            var options = Options(DHTTransport.Tcp);
            options.EnableNatTraversal = true;
            options.NatPollInterval = TimeSpan.FromMilliseconds(75);
            return options;
        }

        /// <summary>Names a random Traversal node at one TCP endpoint.</summary>
        /// <param name="address">The address.</param>
        /// <returns>The named node.</returns>
        private static DHTTraversalNode Traversal(string address)
        {
            return new DHTTraversalNode(NodeHash(), new[] { new DHTEndpoint(IPAddress.Parse(address), 42000, 0) });
        }

        /// <summary>Wraps the default table, records its use and injects a peer into every query result.</summary>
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
            /// <param name="injected">The peer injected into results.</param>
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
            private readonly DHTTraversalNode _traversal;
            /// <summary>The number of Traversal node selections for the punched destination.</summary>
            private int _traversalSelections;

            /// <summary>Gets the number of Traversal node selections for the punched destination.</summary>
            internal int TraversalSelections => Volatile.Read(ref _traversalSelections);

            /// <summary>Creates the selector.</summary>
            /// <param name="punchedNodeId">The destination that must be punched.</param>
            /// <param name="traversal">The Traversal node to use.</param>
            internal PunchOnlySelector(string punchedNodeId, DHTTraversalNode traversal)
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
            public IReadOnlyList<DHTTraversalNode> SelectTraversalNodes(DHTPeer destination,
                IReadOnlyList<DHTTraversalNode> registeredTraversalNodes, DHTRouteContext context)
            {
                if (destination.NodeId != _punchedNodeId)
                {
                    return _default.SelectTraversalNodes(destination, registeredTraversalNodes, context);
                }
                Interlocked.Increment(ref _traversalSelections);
                // The unusable first entry checks that the node skips peers that cannot introduce the destination.
                return new[] { new DHTTraversalNode(destination.NodeId, _traversal.Endpoints), _traversal };
            }
        }
    }
}
