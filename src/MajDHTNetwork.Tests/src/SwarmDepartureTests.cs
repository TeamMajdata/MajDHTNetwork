#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks that nodes tell their swarms when they leave, and what those that are told do about it.</summary>
    public sealed class SwarmDepartureTests
    {
        /// <summary>The block size of the published content.</summary>
        private const int BlockSize = 1024;

        /// <summary>A node that stops providing content, or stops altogether, is not named to others but listed as departed.</summary>
        /// <param name="transport">The only transport of the nodes.</param>
        /// <param name="stopsNode">Whether the node stops altogether.</param>
        /// <returns>Completion after the node left.</returns>
        [Theory]
        [InlineData(DHTTransport.Tcp, false)]
        [InlineData(DHTTransport.Tcp, true)]
        [InlineData(DHTTransport.Udp, false)]
        [InlineData(DHTTransport.Udp, true)]
        public async Task LeavingNodesAreNoLongerNamed(DHTTransport transport, bool stopsNode)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            await using var seed = new MajDHTNode(SmallBlocks(transport));
            await using var leaver = new MajDHTNode(SmallBlocks(transport));
            await using var asker = new MajDHTNode(SmallBlocks(transport));
            await Task.WhenAll(seed.StartAsync(token), leaver.StartAsync(token), asker.StartAsync(token));
            var manifest = await seed.PublishAsync(new MemoryStream(Crypto.Random(BlockSize * 4)), token);
            await leaver.JoinAsync(seed.LocalPeer, token);
            await leaver.DownloadAsync(manifest.InfoHash, new MemoryStream(), token);
            await AssertNamedAsync(leaver.NodeId, asker, seed, manifest, token);
            Assert.Contains(await seed.FindPeersAsync(manifest.InfoHash, token), peer => peer.NodeId == leaver.NodeId);
            if (stopsNode)
            {
                await leaver.StopAsync();
                var changes = await ExchangeAsync(asker, seed, manifest, token);
                Assert.Equal(leaver.NodeId, Assert.Single(changes.Departed));
            }
            else
            {
                Assert.True(leaver.StopProviding(manifest.InfoHash));
                await WaitUntilDepartedAsync(leaver.NodeId, asker, seed, manifest, token);
            }
            Assert.DoesNotContain(await seed.FindPeersAsync(manifest.InfoHash, token), peer => peer.NodeId == leaver.NodeId);
        }

        /// <summary>A node whose download is stopped before it has every block is not named to others any more.</summary>
        /// <returns>Completion after the node left.</returns>
        [Fact]
        public async Task StoppedDownloadsLeaveTheSwarm()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var store = new GatedStore();
            await using var seed = new MajDHTNode(SmallBlocks(DHTTransport.Tcp), contentStore: store);
            await using var leaver = new MajDHTNode(SmallBlocks(DHTTransport.Tcp));
            await using var asker = new MajDHTNode(SmallBlocks(DHTTransport.Tcp));
            await Task.WhenAll(seed.StartAsync(token), leaver.StartAsync(token), asker.StartAsync(token));
            var manifest = await seed.PublishAsync(new MemoryStream(content), token);
            store.Lose(Describe(content, BlockSize).Tree.LeafId(1));
            await leaver.JoinAsync(seed.LocalPeer, token);
            await using var download = leaver.StartDownload(manifest.InfoHash, new MemoryStream());
            while (download.CompletedBlocks < 3)
            {
                await Task.Delay(10, token);
            }
            await AssertNamedAsync(leaver.NodeId, asker, seed, manifest, token);
            await download.DisposeAsync();
            await WaitUntilDepartedAsync(leaver.NodeId, asker, seed, manifest, token);
        }

        /// <summary>A downloading node lists a peer that disappeared without a word, or sent a false block, as departed.</summary>
        /// <param name="sendsFalseData">Whether the peer sends a false block instead of disappearing.</param>
        /// <returns>Completion after the peer was listed.</returns>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task FailedPeersAreListedAsDeparted(bool sendsFalseData)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var (manifest, tree) = Describe(content, BlockSize);
            await using var peer = new ScriptedPeer(IPAddress.Loopback);
            var blocks = new Bitfield(manifest.BlockCount);
            peer.Script((packet, source) =>
            {
                using var response = new Wire();
                if (packet.Kind == (byte)Operation.Have)
                {
                    HaveMessage.WriteResponse(response, manifest, blocks, SwarmChanges.None);
                }
                else if (packet.Kind == (byte)Operation.Block)
                {
                    using var request = new Wire(packet.Body);
                    BlockMessage.WriteResponse(response, new byte[BlockSize], tree, BlockMessage.ReadRequest(request).Index);
                }
                return (ResponseStatus.Success, response.ToArray());
            });
            var options = SmallBlocks(DHTTransport.Tcp);
            options.HaveRefreshInterval = TimeSpan.FromMilliseconds(50);
            await using var client = new MajDHTNode(options);
            await using var asker = new MajDHTNode(options);
            await Task.WhenAll(client.StartAsync(token), asker.StartAsync(token));
            Assert.Equal(ResponseStatus.Success, await SendAsync(peer, client, Operation.Announce, manifest, token));
            await using var download = client.StartDownload(manifest.InfoHash, new MemoryStream());
            await WaitForQuestionsAsync(peer, 2, token);
            await AssertNamedAsync(peer.Peer.NodeId, asker, client, manifest, token);
            if (sendsFalseData)
            {
                blocks.Set(1, true);
            }
            else
            {
                await peer.DisposeAsync();
            }
            await WaitUntilDepartedAsync(peer.Peer.NodeId, asker, client, manifest, token);
        }

        /// <summary>A peer that claims that everybody departed cannot keep a download from the others.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task FalseDeparturesDoNotStopADownload()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var (manifest, tree) = Describe(content, BlockSize);
            var foundStore = new GatedStore();
            var introducedStore = new GatedStore();
            var options = SmallBlocks(DHTTransport.Tcp);
            options.HaveRefreshInterval = TimeSpan.FromMilliseconds(50);
            await using var client = new MajDHTNode(options);
            await using var found = new MajDHTNode(options, contentStore: foundStore);
            await using var introduced = new MajDHTNode(options, contentStore: introducedStore, routingTable: new EmptyRoutingTable());
            await Task.WhenAll(client.StartAsync(token), found.StartAsync(token), introduced.StartAsync(token));
            await using var liar = new ScriptedPeer(IPAddress.Loopback);
            liar.Script((packet, source) =>
            {
                using var response = new Wire();
                if (packet.Kind == (byte)Operation.Have)
                {
                    var changes = new SwarmChanges(new[] { introduced.LocalPeer }, new[] { introduced.NodeId, found.NodeId, client.NodeId });
                    HaveMessage.WriteResponse(response, manifest, new Bitfield(manifest.BlockCount), changes);
                }
                return (ResponseStatus.Success, response.ToArray());
            });
            Assert.Equal(ResponseStatus.Success, await SendAsync(liar, client, Operation.Announce, manifest, token));
            await introduced.PublishAsync(new MemoryStream(content), token);
            await found.JoinAsync(client.LocalPeer, token);
            await found.PublishAsync(new MemoryStream(content), token);
            // Neither of the two has every block, and both answer slowly enough to be talked about before.
            introducedStore.Lose(tree.LeafId(1));
            foundStore.Lose(tree.LeafId(2));
            introducedStore.Hold(tree.LeafId(2));
            foundStore.Hold(tree.LeafId(1));
            using var destination = new MemoryStream();
            var download = client.DownloadAsync(manifest.InfoHash, destination, token);
            await WaitForQuestionsAsync(liar, 10, token);
            introducedStore.Release();
            foundStore.Release();
            await download;
            Assert.True(BytesEqual(content, destination.ToArray()));
        }

        /// <summary>A peer that leaves takes no further part in a running download, but nobody can speak for another peer.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task PeersLeaveDownloadsThemselves()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var (manifest, _) = Describe(content, BlockSize);
            await using var peer = new ScriptedPeer(IPAddress.Loopback);
            await using var stranger = new ScriptedPeer(IPAddress.Loopback);
            peer.Script((packet, source) => AnswerWithoutBlocks(packet, manifest));
            var options = SmallBlocks(DHTTransport.Tcp);
            options.HaveRefreshInterval = TimeSpan.FromMilliseconds(50);
            await using var client = new MajDHTNode(options);
            await using var seed = new MajDHTNode(options);
            await Task.WhenAll(client.StartAsync(token), seed.StartAsync(token));
            Assert.Equal(ResponseStatus.Success, await SendAsync(peer, client, Operation.Announce, manifest, token));
            using var destination = new MemoryStream();
            var download = client.DownloadAsync(manifest.InfoHash, destination, token);
            await WaitForQuestionsAsync(peer, 2, token);
            Assert.Equal(ResponseStatus.Success, await SendAsync(stranger, client, Operation.Leave, manifest, token));
            await WaitForQuestionsAsync(peer, peer.Received(Operation.Have) + 3, token);
            Assert.Equal(ResponseStatus.Success, await SendAsync(peer, client, Operation.Leave, manifest, token));
            // One more question may have been on its way.
            await Task.Delay(100, token);
            var questions = peer.Received(Operation.Have);
            await Task.Delay(500, token);
            Assert.Equal(questions, peer.Received(Operation.Have));
            Assert.Empty(await client.FindPeersAsync(manifest.InfoHash, token));
            await seed.JoinAsync(client.LocalPeer, token);
            await seed.PublishAsync(new MemoryStream(content), token);
            await download;
            Assert.True(BytesEqual(content, destination.ToArray()));
        }

        /// <summary>A stopping node tells each peer about all their common swarms with one message.</summary>
        /// <returns>Completion after the node stopped.</returns>
        [Fact]
        public async Task OneMessageCoversEverySwarm()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            await using var peer = new ScriptedPeer(IPAddress.Loopback);
            var departed = new List<string>();
            peer.Script((packet, source) =>
            {
                if (packet.Kind == (byte)Operation.Leave)
                {
                    using var request = new Wire(packet.Body);
                    departed.AddRange(LeaveMessage.ReadRequest(request));
                }
                return (0, Array.Empty<byte>());
            });
            await using var node = new MajDHTNode(SmallBlocks(DHTTransport.Tcp));
            await node.StartAsync(token);
            var expected = new List<string>();
            for (var index = 0; index < 3; index++)
            {
                var manifest = await node.PublishAsync(new MemoryStream(Crypto.Random(BlockSize)), token);
                expected.Add(manifest.InfoHash);
                Assert.Equal(ResponseStatus.Success, await SendAsync(peer, node, Operation.Have, manifest, token));
            }
            // Nobody asked for the last content, so nobody has to be told about it.
            await node.PublishAsync(new MemoryStream(Crypto.Random(BlockSize)), token);
            await node.StopAsync();
            Assert.Equal(1, peer.Received(Operation.Leave));
            expected.Sort(StringComparer.Ordinal);
            departed.Sort(StringComparer.Ordinal);
            Assert.Equal(expected, departed);
        }

        /// <summary>A node stops soon even if none of the peers it tells is reachable any more.</summary>
        /// <returns>Completion after the node stopped.</returns>
        [Fact]
        public async Task StoppingDoesNotWaitForSilentPeers()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var token = deadline.Token;
            var options = SmallBlocks(DHTTransport.Udp);
            options.RequestTimeout = TimeSpan.FromSeconds(20);
            await using var node = new MajDHTNode(options);
            await node.StartAsync(token);
            var manifest = await node.PublishAsync(new MemoryStream(Crypto.Random(BlockSize)), token);
            for (var index = 0; index < 3; index++)
            {
                // These nodes serve nothing, so they disappear without telling anybody.
                await using var lost = new MajDHTNode(SmallBlocks(DHTTransport.Udp));
                await lost.StartAsync(token);
                await lost.HaveAsync(node.LocalPeer, new HaveRequest(HaveMode.BlocksAndPeers, manifest.InfoHash), token);
            }
            var clock = Stopwatch.StartNew();
            await node.StopAsync();
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5), "The node must not wait until the requests time out.");
        }

        /// <summary>Content that is published again right after it was withdrawn does not make the remaining peers forget the node.</summary>
        /// <returns>Completion after the content was withdrawn and published.</returns>
        [Fact]
        public async Task RepublishedContentIsNotLeft()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var options = SmallBlocks(DHTTransport.Tcp);
            // One message is sent at a time.
            options.MaxConcurrentRequests = 2;
            await using var node = new MajDHTNode(options);
            await node.StartAsync(token);
            var content = Crypto.Random(BlockSize);
            var manifest = await node.PublishAsync(new MemoryStream(content), token);
            var told = 0;
            using var republished = new ManualResetEventSlim();
            await using var first = new ScriptedPeer(IPAddress.Loopback);
            await using var second = new ScriptedPeer(IPAddress.Loopback);
            foreach (var peer in new[] { first, second })
            {
                peer.Script((packet, source) =>
                {
                    if (packet.Kind == (byte)Operation.Leave)
                    {
                        Interlocked.Increment(ref told);
                        republished.Wait(token);
                    }
                    return (0, Array.Empty<byte>());
                });
                Assert.Equal(ResponseStatus.Success, await SendAsync(peer, node, Operation.Have, manifest, token));
            }
            Assert.True(node.StopProviding(manifest.InfoHash));
            while (Volatile.Read(ref told) == 0)
            {
                await Task.Delay(10, token);
            }
            await node.PublishAsync(new MemoryStream(content), token);
            republished.Set();
            await Task.Delay(500, token);
            Assert.Equal(1, Volatile.Read(ref told));
        }

        /// <summary>A download that goes on after its content was withdrawn does not claim to take part in the swarm.</summary>
        /// <returns>Completion after the questions.</returns>
        [Fact]
        public async Task WithdrawnDownloadsAskForBlocksOnly()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var (manifest, _) = Describe(Crypto.Random(BlockSize * 4), BlockSize);
            await using var peer = new ScriptedPeer(IPAddress.Loopback);
            var modes = new List<HaveMode>();
            peer.Script((packet, source) =>
            {
                if (packet.Kind == (byte)Operation.Have)
                {
                    using var request = new Wire(packet.Body);
                    lock (modes)
                    {
                        modes.Add(HaveMessage.ReadRequest(request).Mode);
                    }
                }
                return AnswerWithoutBlocks(packet, manifest);
            });
            var options = SmallBlocks(DHTTransport.Tcp);
            options.HaveRefreshInterval = TimeSpan.FromMilliseconds(50);
            options.PeerRefreshInterval = TimeSpan.FromMilliseconds(50);
            await using var client = new MajDHTNode(options);
            await client.StartAsync(token);
            Assert.Equal(ResponseStatus.Success, await SendAsync(peer, client, Operation.Announce, manifest, token));
            await using var download = client.StartDownload(manifest.InfoHash, new MemoryStream());
            await WaitForQuestionsAsync(peer, 3, token);
            Assert.True(client.StopProviding(manifest.InfoHash));
            // One more question may have been on its way.
            await WaitForQuestionsAsync(peer, peer.Received(Operation.Have) + 2, token);
            int settled;
            lock (modes)
            {
                settled = modes.Count;
                Assert.Contains(HaveMode.BlocksAndPeers, modes);
            }
            await WaitForQuestionsAsync(peer, settled + 5, token);
            lock (modes)
            {
                Assert.All(modes.GetRange(settled, modes.Count - settled), mode => Assert.Equal(HaveMode.Blocks, mode));
            }
        }

        /// <summary>Answers a question for blocks with the manifest and an empty bitfield, and other requests with an empty result.</summary>
        /// <param name="packet">The request.</param>
        /// <param name="manifest">The manifest.</param>
        /// <returns>The status and the result.</returns>
        private static (byte Status, byte[] Body) AnswerWithoutBlocks(Packet packet, DHTManifest manifest)
        {
            using var response = new Wire();
            if (packet.Kind == (byte)Operation.Have)
            {
                HaveMessage.WriteResponse(response, manifest, new Bitfield(manifest.BlockCount), SwarmChanges.None);
            }
            return (ResponseStatus.Success, response.ToArray());
        }

        /// <summary>Lets a scripted peer announce itself, ask for blocks or leave.</summary>
        /// <param name="peer">The scripted peer.</param>
        /// <param name="node">The receiving node.</param>
        /// <param name="operation">The operation.</param>
        /// <param name="manifest">The manifest of the swarm's content.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>The status of the response.</returns>
        private static async Task<byte> SendAsync(ScriptedPeer peer, MajDHTNode node, Operation operation, DHTManifest manifest, CancellationToken token)
        {
            using var body = new Wire();
            switch (operation)
            {
                case Operation.Announce:
                    AnnounceMessage.WriteRequest(body, manifest.InfoHash);
                    break;
                case Operation.Have:
                    HaveMessage.WriteRequest(body, HaveMode.BlocksAndPeers, manifest.InfoHash);
                    break;
                default:
                    LeaveMessage.WriteRequest(body, new[] { manifest.InfoHash });
                    break;
            }
            var (status, _) = await peer.SendAsync(node.LocalPeer, operation, body.ToArray(), token);
            return status;
        }

        /// <summary>Waits until a scripted peer was asked for its blocks some times.</summary>
        /// <param name="peer">The scripted peer.</param>
        /// <param name="count">The number of questions since the start of the test.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>Completion after the last question.</returns>
        private static async Task WaitForQuestionsAsync(ScriptedPeer peer, int count, CancellationToken token)
        {
            while (peer.Received(Operation.Have) < count)
            {
                await Task.Delay(10, token);
            }
        }

        /// <summary>Asks a node about the other peers of a swarm.</summary>
        /// <param name="asker">The asking node.</param>
        /// <param name="node">The node to ask.</param>
        /// <param name="manifest">The manifest of the swarm's content.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>The peers it names and those it lists as departed.</returns>
        private static async Task<SwarmChanges> ExchangeAsync(MajDHTNode asker, MajDHTNode node, DHTManifest manifest, CancellationToken token)
        {
            var response = await asker.HaveAsync(node.LocalPeer, new HaveRequest(HaveMode.BlocksAndPeers, manifest.InfoHash), token);
            return response.Changes;
        }

        /// <summary>Checks that a node names a peer and does not list it as departed.</summary>
        /// <param name="nodeId">The node identifier of the peer.</param>
        /// <param name="asker">The asking node.</param>
        /// <param name="node">The node to ask.</param>
        /// <param name="manifest">The manifest of the swarm's content.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>Completion after the check.</returns>
        private static async Task AssertNamedAsync(string nodeId, MajDHTNode asker, MajDHTNode node, DHTManifest manifest, CancellationToken token)
        {
            var changes = await ExchangeAsync(asker, node, manifest, token);
            Assert.Contains(changes.Present, peer => peer.NodeId == nodeId);
            Assert.DoesNotContain(nodeId, changes.Departed);
        }

        /// <summary>Waits until a node lists a peer as departed, and checks that it does not name the peer then.</summary>
        /// <param name="nodeId">The node identifier of the peer.</param>
        /// <param name="asker">The asking node.</param>
        /// <param name="node">The node to ask.</param>
        /// <param name="manifest">The manifest of the swarm's content.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>Completion after the peer was listed.</returns>
        private static async Task WaitUntilDepartedAsync(string nodeId, MajDHTNode asker, MajDHTNode node, DHTManifest manifest, CancellationToken token)
        {
            var changes = await ExchangeAsync(asker, node, manifest, token);
            while (!changes.Departed.Contains(nodeId))
            {
                await Task.Delay(20, token);
                changes = await ExchangeAsync(asker, node, manifest, token);
            }
            Assert.DoesNotContain(changes.Present, peer => peer.NodeId == nodeId);
        }

        /// <summary>Creates loopback options with small blocks, whose downloads exchange peers only once within the time of a test.</summary>
        /// <param name="transport">The only transport.</param>
        /// <returns>Independent node options.</returns>
        private static DHTNodeOptions SmallBlocks(DHTTransport transport)
        {
            var options = Options(transport);
            options.BlockSize = BlockSize;
            options.PeerRefreshInterval = TimeSpan.FromMinutes(10);
            return options;
        }
    }
}
