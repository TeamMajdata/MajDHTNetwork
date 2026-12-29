#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>
    /// Checks downloads that start from known endpoints. The nodes have neither a useful routing table nor bootstrap endpoints,
    /// so lookups return nobody.
    /// </summary>
    public sealed class InitialPeerDownloadTests
    {
        /// <summary>The block size of the published content.</summary>
        private const int BlockSize = 1024;

        /// <summary>The endpoint of one incomplete peer suffices, because it introduces the peer with the missing block.</summary>
        /// <param name="transport">The only transport of the nodes.</param>
        /// <returns>Completion after the download.</returns>
        [Theory]
        [InlineData(DHTTransport.Tcp)]
        [InlineData(DHTTransport.Udp)]
        public async Task OneKnownEndpointIsEnough(DHTTransport transport)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var store = new GatedStore();
            await using var incomplete = CreateNode(SmallBlocks(transport), store);
            await using var complete = CreateNode(SmallBlocks(transport));
            await using var client = CreateNode(SmallBlocks(transport));
            await Task.WhenAll(incomplete.StartAsync(token), complete.StartAsync(token), client.StartAsync(token));
            var manifest = await incomplete.PublishAsync(new MemoryStream(content), token);
            store.Lose(Describe(content, BlockSize).Tree.LeafId(1));
            await complete.PublishAsync(new MemoryStream(content), token);
            await complete.HaveAsync(incomplete.LocalPeer, new HaveRequest(HaveMode.BlocksAndPeers, manifest.InfoHash), token);
            await Assert.ThrowsAnyAsync<IOException>(() => client.DownloadAsync(manifest.InfoHash, new MemoryStream(), token));
            using var destination = new MemoryStream();
            await using var download = client.StartDownload(manifest.InfoHash, destination, initialPeers: new[] { Endpoint(incomplete) });
            await download.Completion;
            Assert.True(BytesEqual(content, destination.ToArray()));
        }

        /// <summary>Endpoints that are dead, silent, this node itself or a node without the content do not hold up a download.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task UselessEndpointsDoNotHoldUpADownload()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var options = SmallBlocks(DHTTransport.Tcp);
            options.RequestTimeout = TimeSpan.FromSeconds(10);
            using var silent = new SilentNodes(4);
            await using var seed = CreateNode(options);
            await using var stranger = CreateNode(options);
            await using var client = CreateNode(options);
            await Task.WhenAll(seed.StartAsync(token), stranger.StartAsync(token), client.StartAsync(token));
            var manifest = await seed.PublishAsync(new MemoryStream(content), token);
            var endpoints = new List<IPEndPoint> { ClosedEndpoint(), Endpoint(client), Endpoint(stranger) };
            foreach (var peer in silent.Peers)
            {
                endpoints.Add(new IPEndPoint(peer.Address(), peer.TcpPort()));
            }
            endpoints.Add(Endpoint(seed));
            using var destination = new MemoryStream();
            var clock = Stopwatch.StartNew();
            await using var download = client.StartDownload(manifest.InfoHash, destination, initialPeers: endpoints);
            await download.Completion;
            Assert.True(clock.Elapsed < options.RequestTimeout, "The download must not wait for the silent endpoints.");
            Assert.True(BytesEqual(content, destination.ToArray()));
            Assert.Equal(silent.Peers.Count, silent.AskedCount);
        }

        /// <summary>Every block arrives from a known endpoint while the lookup is still waiting for silent nodes.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task SlowLookupsDoNotHoldUpADownload()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            using var silent = new SilentNodes(3);
            await using var seed = CreateNode(SmallBlocks(DHTTransport.Tcp));
            await using var client = new MajDHTNode(SmallBlocks(DHTTransport.Tcp), routingTable: new FixedRoutingTable(silent.Peers));
            await using var other = new MajDHTNode(SmallBlocks(DHTTransport.Tcp), routingTable: new FixedRoutingTable(silent.Peers));
            await Task.WhenAll(seed.StartAsync(token), client.StartAsync(token), other.StartAsync(token));
            var manifest = await seed.PublishAsync(new MemoryStream(Crypto.Random(BlockSize * 4)), token);
            // This node does the same lookup at the same time.
            var lookup = other.FindPeersAsync(manifest.InfoHash, token);
            await using var download = client.StartDownload(manifest.InfoHash, new MemoryStream(), initialPeers: new[] { Endpoint(seed) });
            while (download.CompletedBlocks < manifest.BlockCount)
            {
                await Task.Delay(10, token);
            }
            Assert.False(lookup.IsCompleted, "The download must not wait for the lookup.");
            await download.Completion;
            Assert.Empty(await lookup);
        }

        /// <summary>
        /// A node that answers only after another one returned the manifest still takes part. It listens on the transport that is
        /// not preferred.
        /// </summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task LateAnswersServeTheDownload()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var store = new GatedStore();
            var options = SmallBlocks(DHTTransport.Udp);
            options.TcpPort = 0;
            await using var incomplete = CreateNode(SmallBlocks(DHTTransport.Udp), store);
            await using var complete = CreateNode(SmallBlocks(DHTTransport.Tcp));
            await using var client = CreateNode(options);
            await Task.WhenAll(incomplete.StartAsync(token), complete.StartAsync(token), client.StartAsync(token));
            var manifest = await incomplete.PublishAsync(new MemoryStream(content), token);
            store.Lose(Describe(content, BlockSize).Tree.LeafId(1));
            await complete.PublishAsync(new MemoryStream(content), token);
            using var destination = new MemoryStream();
            var endpoints = new[] { Endpoint(complete), Endpoint(incomplete) };
            await using var download = client.StartDownload(manifest.InfoHash, destination, initialPeers: endpoints);
            await download.Completion;
            Assert.True(BytesEqual(content, destination.ToArray()));
        }

        /// <summary>A download whose only peer disappears goes on once a node listens at the known endpoint again.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task LostPeersAreContactedAgain()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var store = new GatedStore();
            await using var client = CreateNode(SmallBlocks(DHTTransport.Tcp));
            await using var first = CreateNode(SmallBlocks(DHTTransport.Tcp), store);
            await Task.WhenAll(client.StartAsync(token), first.StartAsync(token));
            var manifest = await first.PublishAsync(new MemoryStream(content), token);
            store.Lose(Describe(content, BlockSize).Tree.LeafId(1));
            var endpoint = Endpoint(first);
            using var destination = new MemoryStream();
            await using var download = client.StartDownload(manifest.InfoHash, destination, initialPeers: new[] { endpoint });
            while (download.CompletedBlocks < 3)
            {
                await Task.Delay(10, token);
            }
            await first.StopAsync();
            var options = SmallBlocks(DHTTransport.Tcp);
            options.TcpPort = endpoint.Port;
            await using var second = CreateNode(options);
            await second.StartAsync(token);
            await second.PublishAsync(new MemoryStream(content), token);
            await download.Completion;
            Assert.True(BytesEqual(content, destination.ToArray()));
        }

        /// <summary>The only peer goes on serving the other blocks after a request for one block timed out over TCP.</summary>
        /// <returns>Completion after all blocks but the held one arrived.</returns>
        [Fact]
        public async Task TimeoutsDoNotCutOffTheOnlyPeer()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var store = new GatedStore();
            store.Hold(Describe(content, BlockSize).Tree.LeafId(2));
            var options = SmallBlocks(DHTTransport.Tcp);
            options.RequestTimeout = TimeSpan.FromMilliseconds(300);
            await using var seed = CreateNode(SmallBlocks(DHTTransport.Tcp), store);
            await using var client = CreateNode(options);
            await Task.WhenAll(seed.StartAsync(token), client.StartAsync(token));
            var manifest = await seed.PublishAsync(new MemoryStream(content), token);
            await using var download = client.StartDownload(manifest.InfoHash, new MemoryStream(), initialPeers: new[] { Endpoint(seed) });
            await WaitForBlocksAsync(download, 3, token);
        }

        /// <summary>A node that sent a false block is not contacted again, although it was named by the caller.</summary>
        /// <returns>Completion after further contacts would have been due.</returns>
        [Fact]
        public async Task BannedPeersAreNotContactedAgain()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var (manifest, tree) = Describe(Crypto.Random(BlockSize * 4), BlockSize);
            await using var peer = new ScriptedPeer(IPAddress.Loopback);
            peer.Script((packet, source) =>
            {
                using var response = new Wire();
                if (packet.Kind == (byte)Operation.Have)
                {
                    HaveMessage.WriteResponse(response, manifest, Bitfield.Full(manifest.BlockCount), SwarmChanges.None);
                }
                else if (packet.Kind == (byte)Operation.Block)
                {
                    using var request = new Wire(packet.Body);
                    BlockMessage.WriteResponse(response, new byte[BlockSize], tree, BlockMessage.ReadRequest(request).Index);
                }
                return (ResponseStatus.Success, response.ToArray());
            });
            await using var client = CreateNode(SmallBlocks(DHTTransport.Tcp));
            await client.StartAsync(token);
            await using var download = client.StartDownload(manifest.InfoHash, new MemoryStream(), initialPeers: new[] { peer.Endpoint });
            while (peer.Received(Operation.Block) == 0)
            {
                await Task.Delay(10, token);
            }
            await Task.Delay(500, token);
            Assert.Equal(1, peer.Received(Operation.Hello));
            Assert.Empty(SavedEndpoints(await download.ExportStateAsync(token), manifest));
        }

        /// <summary>
        /// A new node that knows nobody completes an interrupted download with nothing but its state, which keeps the endpoint
        /// of the peer while that is gone.
        /// </summary>
        /// <param name="transport">The only transport of the nodes.</param>
        /// <returns>Completion after the resumed download.</returns>
        [Theory]
        [InlineData(DHTTransport.Tcp)]
        [InlineData(DHTTransport.Udp)]
        public async Task SavedEndpointsAreEnoughToResume(DHTTransport transport)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var store = new GatedStore();
            await using var seed = CreateNode(SmallBlocks(transport), store);
            await seed.StartAsync(token);
            var manifest = await seed.PublishAsync(new MemoryStream(content), token);
            store.Lose(Describe(content, BlockSize).Tree.LeafId(2));
            var expected = new[] { DHTEndpoint.Observed(transport, Endpoint(seed)) };
            using var destination = new MemoryStream();
            byte[] state;
            await using (var first = CreateNode(SmallBlocks(transport)))
            {
                await first.StartAsync(token);
                await using var download = first.StartDownload(manifest.InfoHash, destination, initialPeers: new[] { Endpoint(seed) });
                await WaitForBlocksAsync(download, 3, token);
                state = await download.ExportStateAsync(token);
            }
            Assert.Equal(expected, SavedEndpoints(state, manifest));
            await seed.PublishAsync(new MemoryStream(content), token);
            destination.Position = 0;
            await using var second = CreateNode(SmallBlocks(transport));
            await second.StartAsync(token);
            await using var resumed = second.StartDownload(manifest.InfoHash, destination, state);
            await resumed.Completion;
            Assert.True(BytesEqual(content, destination.ToArray()));
            Assert.Equal(expected, SavedEndpoints(await resumed.ExportStateAsync(token), manifest));
        }

        /// <summary>Exporting the state again before any peer answered loses none of the saved endpoints.</summary>
        /// <returns>Completion after the second export.</returns>
        [Fact]
        public async Task SavedEndpointsSurviveSilence()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var (manifest, tree) = Describe(Crypto.Random(BlockSize * 4), BlockSize);
            var closed = ClosedEndpoint();
            var endpoints = new[] { DHTEndpoint.Observed(DHTTransport.Tcp, closed), DHTEndpoint.Observed(DHTTransport.Udp, closed) };
            var state = DownloadState.Encode(manifest, new Bitfield(manifest.BlockCount), tree, endpoints);
            await using var client = CreateNode(SmallBlocks(DHTTransport.Tcp));
            await client.StartAsync(token);
            await using var download = client.StartDownload(manifest.InfoHash, new MemoryStream(), state);
            while (download.Manifest == null)
            {
                await Task.Delay(10, token);
            }
            await Task.Delay(200, token);
            Assert.Equal(endpoints, SavedEndpoints(await download.ExportStateAsync(token), manifest));
        }

        /// <summary>An endpoint that both the caller and the state name is contacted once.</summary>
        /// <returns>Completion after the peer had time for further contacts.</returns>
        [Fact]
        public async Task EndpointsNamedTwiceAreContactedOnce()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var (manifest, tree) = Describe(Crypto.Random(BlockSize * 4), BlockSize);
            await using var peer = new ScriptedPeer(IPAddress.Loopback);
            peer.Script((packet, source) =>
            {
                using var response = new Wire();
                if (packet.Kind == (byte)Operation.Have)
                {
                    HaveMessage.WriteResponse(response, manifest, new Bitfield(manifest.BlockCount), SwarmChanges.None);
                }
                return (ResponseStatus.Success, response.ToArray());
            });
            var saved = new[] { DHTEndpoint.Observed(DHTTransport.Tcp, peer.Endpoint) };
            var state = DownloadState.Encode(manifest, new Bitfield(manifest.BlockCount), tree, saved);
            await using var client = CreateNode(SmallBlocks(DHTTransport.Tcp));
            await client.StartAsync(token);
            await using var download = client.StartDownload(manifest.InfoHash, new MemoryStream(), state, new[] { peer.Endpoint, peer.Endpoint });
            while (peer.Received(Operation.Have) < 2)
            {
                await Task.Delay(10, token);
            }
            Assert.Equal(1, peer.Received(Operation.Hello));
        }

        /// <summary>A node is asked at the named endpoint even if a lookup returns it at an outdated one.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task NamedEndpointsReplaceOutdatedOnes()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var identity = new DHTIdentity();
            await using var client = CreateNode(SmallBlocks(DHTTransport.Tcp));
            await using var seed = new MajDHTNode(SmallBlocks(DHTTransport.Tcp), identity, routingTable: new EmptyRoutingTable());
            await Task.WhenAll(client.StartAsync(token), seed.StartAsync(token));
            var manifest = await seed.PublishAsync(new MemoryStream(content), token);
            await using (var former = new ScriptedPeer(IPAddress.Loopback, identity))
            {
                using var body = new Wire();
                AnnounceMessage.WriteRequest(body, manifest.InfoHash);
                await former.SendAsync(client.LocalPeer, Operation.Announce, body.ToArray(), token);
            }
            Assert.Equal(seed.NodeId, Assert.Single(await client.FindPeersAsync(manifest.InfoHash, token)).NodeId);
            using var destination = new MemoryStream();
            await using var download = client.StartDownload(manifest.InfoHash, destination, initialPeers: new[] { Endpoint(seed) });
            await download.Completion;
            Assert.True(BytesEqual(content, destination.ToArray()));
        }

        /// <summary>Content that this node already holds is written without contacting anybody.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task HeldContentNeedsNoPeers()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            await using var peer = new ScriptedPeer(IPAddress.Loopback);
            await using var node = CreateNode(SmallBlocks(DHTTransport.Tcp));
            await node.StartAsync(token);
            var manifest = await node.PublishAsync(new MemoryStream(content), token);
            using var destination = new MemoryStream();
            await using var download = node.StartDownload(manifest.InfoHash, destination, initialPeers: new[] { peer.Endpoint });
            await download.Completion;
            Assert.True(BytesEqual(content, destination.ToArray()));
            // A contact that the download started would arrive by then.
            await Task.Delay(200, token);
            Assert.Equal(0, peer.Received(Operation.Hello));
        }

        /// <summary>A node behind NAT registers with the initial peer, so that others can reach it through that one.</summary>
        /// <returns>Completion after the registration.</returns>
        [Fact]
        public async Task InitialPeersHelpToPunchHoles()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var options = SmallBlocks(DHTTransport.Tcp);
            options.EnableNatTraversal = true;
            await using var seed = CreateNode(options);
            await using var client = CreateNode(options);
            await Task.WhenAll(seed.StartAsync(token), client.StartAsync(token));
            var manifest = await seed.PublishAsync(new MemoryStream(Crypto.Random(BlockSize)), token);
            await using var download = client.StartDownload(manifest.InfoHash, new MemoryStream(), initialPeers: new[] { Endpoint(seed) });
            await download.Completion;
            while (client.LocalContact.Hints.Count == 0)
            {
                await Task.Delay(10, token);
            }
            Assert.Equal(seed.NodeId, Assert.Single(client.LocalContact.Hints).NodeId);
        }

        /// <summary>Rejects endpoints that cannot belong to one remote node, and too many of them.</summary>
        /// <returns>Completion after the checks.</returns>
        [Fact]
        public async Task InvalidEndpointsAreRejected()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await using var client = CreateNode(SmallBlocks(DHTTransport.Tcp));
            await client.StartAsync(deadline.Token);
            var valid = new IPEndPoint(IPAddress.Loopback, 1);
            foreach (var invalid in new[] { null!, new IPEndPoint(IPAddress.Loopback, 0), new IPEndPoint(IPAddress.Any, 1), new IPEndPoint(IPAddress.Parse("224.0.0.1"), 1) })
            {
                Assert.ThrowsAny<ArgumentException>(() => client.StartDownload(NodeHash(), new MemoryStream(), initialPeers: new[] { valid, invalid }));
            }
            var many = new IPEndPoint[17];
            Array.Fill(many, valid);
            Assert.ThrowsAny<ArgumentException>(() => client.StartDownload(NodeHash(), new MemoryStream(), initialPeers: many));
            await using var download = client.StartDownload(NodeHash(), new MemoryStream(), initialPeers: many[1..]);
            await Assert.ThrowsAnyAsync<IOException>(() => download.Completion);
        }

        /// <summary>Reads the endpoints in the state of a download.</summary>
        /// <param name="state">The encoded state.</param>
        /// <param name="manifest">The manifest of the content.</param>
        /// <returns>The endpoints in their order.</returns>
        private static IReadOnlyList<DHTEndpoint> SavedEndpoints(byte[] state, DHTManifest manifest)
        {
            return DownloadState.Parse(state, manifest.InfoHash).Endpoints;
        }

        /// <summary>Waits until a download wrote some blocks.</summary>
        /// <param name="download">The download.</param>
        /// <param name="count">The number of blocks.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>Completion once the blocks are written.</returns>
        private static async Task WaitForBlocksAsync(DHTDownload download, int count, CancellationToken token)
        {
            while (download.CompletedBlocks < count)
            {
                await Task.Delay(10, token);
            }
        }

        /// <summary>Creates a node that knows nobody and never learns of anybody through the DHT.</summary>
        /// <param name="options">The node options.</param>
        /// <param name="store">The content store, or null for a new one.</param>
        /// <returns>The node, which is not started.</returns>
        private static MajDHTNode CreateNode(DHTNodeOptions options, IDHTContentStore? store = null)
        {
            return new MajDHTNode(options, contentStore: store, routingTable: new EmptyRoutingTable());
        }

        /// <summary>Gets the endpoint of a node with one transport.</summary>
        /// <param name="node">The running node.</param>
        /// <returns>Its listener endpoint.</returns>
        private static IPEndPoint Endpoint(MajDHTNode node)
        {
            var peer = node.LocalPeer;
            return new IPEndPoint(peer.Address(), peer.TcpPort() != 0 ? peer.TcpPort() : peer.UdpPort());
        }

        /// <summary>Finds an endpoint at which nobody listens.</summary>
        /// <returns>The endpoint.</returns>
        private static IPEndPoint ClosedEndpoint()
        {
            using var listeners = new SilentNodes(1);
            return new IPEndPoint(IPAddress.Loopback, listeners.Peers[0].TcpPort());
        }

        /// <summary>Creates loopback options with small blocks and short waiting times.</summary>
        /// <param name="transport">The only transport.</param>
        /// <returns>Independent node options.</returns>
        private static DHTNodeOptions SmallBlocks(DHTTransport transport)
        {
            var options = Options(transport);
            options.BlockSize = BlockSize;
            options.HaveRefreshInterval = TimeSpan.FromMilliseconds(50);
            return options;
        }
    }
}
