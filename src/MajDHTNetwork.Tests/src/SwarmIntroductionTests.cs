#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks that the peers of a swarm introduce each other, and that false introductions do little harm.</summary>
    public sealed class SwarmIntroductionTests
    {
        /// <summary>The block size of the published content.</summary>
        private const int BlockSize = 1024;

        /// <summary>A download completes with a peer that no lookup returns, because the only known peer introduces it.</summary>
        /// <param name="transport">The only transport of the nodes.</param>
        /// <returns>Completion after the download.</returns>
        [Theory]
        [InlineData(DHTTransport.Tcp)]
        [InlineData(DHTTransport.Udp)]
        public async Task IntroducedPeersCompleteADownload(DHTTransport transport)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var store = new GatedStore();
            await using var incomplete = new MajDHTNode(SmallBlocks(transport), contentStore: store, routingTable: new EmptyRoutingTable());
            await using var unlisted = new MajDHTNode(SmallBlocks(transport));
            await using var client = new MajDHTNode(SmallBlocks(transport));
            await Task.WhenAll(incomplete.StartAsync(token), unlisted.StartAsync(token), client.StartAsync(token));
            var manifest = await incomplete.PublishAsync(new MemoryStream(content), token);
            store.Lose(Describe(content, BlockSize).Tree.LeafId(1));
            await unlisted.PublishAsync(new MemoryStream(content), token);
            await unlisted.HaveAsync(incomplete.LocalPeer, Exchange(manifest), token);
            await client.JoinAsync(incomplete.LocalPeer, token);
            var listed = await client.FindPeersAsync(manifest.InfoHash, token);
            Assert.Equal(incomplete.NodeId, Assert.Single(listed).NodeId);
            using var destination = new MemoryStream();
            await client.DownloadAsync(manifest.InfoHash, destination, token);
            Assert.True(BytesEqual(content, destination.ToArray()));
        }

        /// <summary>
        /// A node names those that take part in the swarm and those that answered it, but neither a node that only asked for the
        /// manifest nor anybody to such a node, and lookups do not return the named nodes.
        /// </summary>
        /// <returns>Completion after the questions.</returns>
        [Fact]
        public async Task OnlyParticipantsAreNamed()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            await using var seed = new MajDHTNode(SmallBlocks(DHTTransport.Udp));
            await using var reader = new MajDHTNode(SmallBlocks(DHTTransport.Udp));
            await using var participant = new MajDHTNode(SmallBlocks(DHTTransport.Udp));
            await using var asker = new MajDHTNode(SmallBlocks(DHTTransport.Udp));
            await Task.WhenAll(seed.StartAsync(token), reader.StartAsync(token), participant.StartAsync(token), asker.StartAsync(token));
            var manifest = await seed.PublishAsync(new MemoryStream(Crypto.Random(BlockSize * 2)), token);
            await reader.JoinAsync(seed.LocalPeer, token);
            Assert.NotNull(await reader.GetManifestAsync(manifest.InfoHash, token));
            var first = await participant.HaveAsync(seed.LocalPeer, Exchange(manifest), token);
            Assert.Empty(first.Changes.Present);
            var second = await asker.HaveAsync(seed.LocalPeer, Exchange(manifest), token);
            var named = Assert.Single(second.Changes.Present);
            Assert.Equal(participant.NodeId, named.NodeId);
            Assert.True(named.SameEndpoints(participant.LocalPeer), "A peer must be named at the endpoint it sent from.");
            var withoutPeers = await reader.HaveAsync(seed.LocalPeer, new HaveRequest(HaveMode.Blocks, manifest.InfoHash), token);
            Assert.Empty(withoutPeers.Changes.Present);
            Assert.Equal(seed.NodeId, Assert.Single(await reader.FindPeersAsync(manifest.InfoHash, token)).NodeId);

            await reader.DownloadAsync(manifest.InfoHash, new MemoryStream(), token);
            var third = await asker.HaveAsync(reader.LocalPeer, Exchange(manifest), token);
            Assert.Contains(third.Changes.Present, peer => peer.NodeId == seed.NodeId && peer.SameEndpoints(seed.LocalPeer));
        }

        /// <summary>Many introduced nodes that never answer neither delay a download nor become known beyond it.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task SilentIntroductionsDoNotHoldUpADownload()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var (manifest, tree) = Describe(content, BlockSize);
            using var silent = new SilentNodes(PeerList.MaxPeers);
            await using var introducer = new ScriptedPeer(IPAddress.Loopback);
            var blocks = new Bitfield(manifest.BlockCount);
            introducer.Script((packet, source) =>
            {
                using var response = new Wire();
                if (packet.Kind == (byte)Operation.Have)
                {
                    HaveMessage.WriteResponse(response, manifest, blocks, new SwarmChanges(silent.Peers, Array.Empty<string>()));
                    // Each answer offers one block more, so the download needs several while the silent nodes are being asked.
                    blocks.Set(Math.Min(blocks.HeldCount, blocks.Count - 1), true);
                }
                else if (packet.Kind == (byte)Operation.Block)
                {
                    using var request = new Wire(packet.Body);
                    var index = BlockMessage.ReadRequest(request).Index;
                    BlockMessage.WriteResponse(response, content.AsSpan(index * BlockSize, BlockSize), tree, index);
                }
                return (0, response.ToArray());
            });
            var options = SmallBlocks(DHTTransport.Tcp);
            options.RequestTimeout = TimeSpan.FromSeconds(10);
            options.HaveRefreshInterval = TimeSpan.FromMilliseconds(50);
            await using var client = new MajDHTNode(options);
            await client.StartAsync(token);
            await AnnounceAsync(introducer, client, manifest, token);
            using var destination = new MemoryStream();
            var clock = Stopwatch.StartNew();
            await client.DownloadAsync(manifest.InfoHash, destination, token);
            Assert.True(clock.Elapsed < options.RequestTimeout, "The download must not wait for the silent nodes.");
            Assert.True(BytesEqual(content, destination.ToArray()));
            Assert.True(silent.AskedCount > 0, "The download must have tried the introduced nodes.");
            var known = new HashSet<string>();
            foreach (var peer in client.KnownPeers)
            {
                known.Add(peer.NodeId);
            }
            foreach (var peer in await client.FindPeersAsync(manifest.InfoHash, token))
            {
                known.Add(peer.NodeId);
            }
            Assert.DoesNotContain(silent.Peers, peer => known.Contains(peer.NodeId));
        }

        /// <summary>A download left with introduced nodes that never answered looks for peers as soon as one without any peer.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task SilentIntroductionsDoNotDelayLookups()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var (manifest, _) = Describe(content, BlockSize);
            using var silent = new SilentNodes(PeerList.MaxPeers);
            await using var introducer = new ScriptedPeer(IPAddress.Loopback);
            introducer.Script((packet, source) =>
            {
                using var response = new Wire();
                if (packet.Kind != (byte)Operation.Have || introducer.Received(Operation.Have) > 1)
                {
                    return (1, Array.Empty<byte>());
                }
                HaveMessage.WriteResponse(response, manifest, new Bitfield(manifest.BlockCount), new SwarmChanges(silent.Peers, Array.Empty<string>()));
                return (0, response.ToArray());
            });
            var options = SmallBlocks(DHTTransport.Tcp);
            options.RequestTimeout = TimeSpan.FromSeconds(10);
            options.HaveRefreshInterval = TimeSpan.FromMilliseconds(50);
            await using var client = new MajDHTNode(options);
            await using var late = new MajDHTNode(options);
            await Task.WhenAll(client.StartAsync(token), late.StartAsync(token));
            await AnnounceAsync(introducer, client, manifest, token);
            using var destination = new MemoryStream();
            var clock = Stopwatch.StartNew();
            var download = client.DownloadAsync(manifest.InfoHash, destination, token);
            while (introducer.Received(Operation.Have) < 2)
            {
                await Task.Delay(10, token);
            }
            await late.JoinAsync(client.LocalPeer, token);
            await late.PublishAsync(new MemoryStream(content), token);
            await download;
            Assert.True(clock.Elapsed < options.RequestTimeout, "The lookup must not wait for the silent nodes.");
            Assert.True(BytesEqual(content, destination.ToArray()));
        }

        /// <summary>A download does not try introduced nodes any more once everybody who introduced them lists them as departed.</summary>
        /// <param name="hasOtherIntroducer">Whether somebody else named the nodes as well, so that they are tried after all.</param>
        /// <returns>Completion after the remaining nodes were tried or would have been.</returns>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task DepartedIntroductionsAreNotTried(bool hasOtherIntroducer)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var (manifest, _) = Describe(Crypto.Random(BlockSize * 4), BlockSize);
            using var silent = new SilentNodes(PeerList.MaxPeers);
            var departed = new List<string>();
            foreach (var peer in silent.Peers)
            {
                departed.Add(peer.NodeId);
            }
            await using var introducer = new ScriptedPeer(IPAddress.Loopback);
            await using var other = new ScriptedPeer(IPAddress.Loopback);
            var named = new SwarmChanges(silent.Peers, Array.Empty<string>());
            var retracted = new SwarmChanges(Array.Empty<DHTPeer>(), departed);
            introducer.Script((packet, source) =>
            {
                // The nodes are taken back once the download heard of them from everybody.
                var last = hasOtherIntroducer ? other : introducer;
                return AnswerHave(packet, manifest, last.Received(Operation.Have) > 2 ? retracted : named);
            });
            other.Script((packet, source) => AnswerHave(packet, manifest, other.Received(Operation.Have) == 1 ? named : SwarmChanges.None));
            var options = SmallBlocks(DHTTransport.Tcp);
            options.RequestTimeout = TimeSpan.FromSeconds(1);
            options.HaveRefreshInterval = TimeSpan.FromMilliseconds(50);
            options.PeerRefreshInterval = TimeSpan.FromMilliseconds(50);
            await using var client = new MajDHTNode(options);
            await client.StartAsync(token);
            await AnnounceAsync(introducer, client, manifest, token);
            if (hasOtherIntroducer)
            {
                await AnnounceAsync(other, client, manifest, token);
            }
            await using var download = client.StartDownload(manifest.InfoHash, new MemoryStream());
            while (introducer.Received(Operation.Have) < 6)
            {
                await Task.Delay(10, token);
            }
            var asked = silent.AskedCount;
            Assert.InRange(asked, 1, PeerList.MaxPeers - 1);
            // By then the questions to the first silent nodes have failed and made room for others.
            await Task.Delay(options.RequestTimeout * 2, token);
            Assert.Equal(hasOtherIntroducer, silent.AskedCount > asked);
        }

        /// <summary>A peer with every block is asked for others from time to time and keeps sending blocks when it refuses.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task CompletePeersSurviveFailedExchanges()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 32);
            var (manifest, tree) = Describe(content, BlockSize);
            await using var peer = new ScriptedPeer(IPAddress.Loopback);
            var questions = new List<HaveMode>();
            peer.Script((packet, source) =>
            {
                using var request = new Wire(packet.Body);
                using var response = new Wire();
                if (packet.Kind == (byte)Operation.Have)
                {
                    questions.Add(HaveMessage.ReadRequest(request).Mode);
                    if (questions.Count > 1)
                    {
                        return (1, Array.Empty<byte>());
                    }
                    HaveMessage.WriteResponse(response, manifest, Bitfield.Full(manifest.BlockCount), SwarmChanges.None);
                }
                else if (packet.Kind == (byte)Operation.Block)
                {
                    // The download has to last for several exchanges.
                    Thread.Sleep(20);
                    var index = BlockMessage.ReadRequest(request).Index;
                    BlockMessage.WriteResponse(response, content.AsSpan(index * BlockSize, BlockSize), tree, index);
                }
                return (0, response.ToArray());
            });
            var options = SmallBlocks(DHTTransport.Tcp);
            options.PeerRefreshInterval = TimeSpan.FromMilliseconds(50);
            options.DownloadStallTimeout = TimeSpan.FromSeconds(3);
            await using var client = new MajDHTNode(options);
            await client.StartAsync(token);
            await AnnounceAsync(peer, client, manifest, token);
            using var destination = new MemoryStream();
            await client.DownloadAsync(manifest.InfoHash, destination, token);
            Assert.True(BytesEqual(content, destination.ToArray()));
            Assert.True(questions.Count >= 3, "A complete peer must be asked for other peers repeatedly.");
            Assert.All(questions, mode => Assert.Equal(HaveMode.BlocksAndPeers, mode));
        }

        /// <summary>A node that can only be reached through a Traversal node is introduced without endpoints and reached the same way.</summary>
        /// <param name="transport">The only transport of the nodes.</param>
        /// <returns>Completion after the download.</returns>
        [Theory]
        [InlineData(DHTTransport.Tcp)]
        [InlineData(DHTTransport.Udp)]
        public async Task IntroducedPeersAreReachedThroughTheirHints(DHTTransport transport)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var store = new GatedStore();
            await using var traversal = new MajDHTNode(PunchingOptions(transport));
            await using var incomplete = new MajDHTNode(PunchingOptions(transport), contentStore: store, routingTable: new EmptyRoutingTable());
            await using var hidden = new MajDHTNode(PunchingOptions(transport));
            await using var client = new MajDHTNode(PunchingOptions(transport));
            await Task.WhenAll(traversal.StartAsync(token), incomplete.StartAsync(token), hidden.StartAsync(token), client.StartAsync(token));
            var manifest = await incomplete.PublishAsync(new MemoryStream(content), token);
            store.Lose(Describe(content, BlockSize).Tree.LeafId(1));
            await hidden.PublishAsync(new MemoryStream(content), token);
            await hidden.RegisterTraversalAsync(traversal.LocalPeer, token);
            Assert.NotEmpty(hidden.LocalContact.Hints);
            // Nothing tells the other nodes where the hidden one listens.
            var concealed = new DHTPeer(hidden.LocalContact, Array.Empty<DHTEndpoint>());
            for (var round = 0; round < 2; round++)
            {
                // The second question uses the path that the first one punched.
                await incomplete.HaveAsync(concealed, Exchange(manifest), token);
            }
            var named = Assert.Single((await client.HaveAsync(incomplete.LocalPeer, Exchange(manifest), token)).Changes.Present);
            Assert.Equal(hidden.NodeId, named.NodeId);
            Assert.Empty(named.Endpoints);
            await client.JoinAsync(incomplete.LocalPeer, token);
            using var destination = new MemoryStream();
            await client.DownloadAsync(manifest.InfoHash, destination, token);
            Assert.True(BytesEqual(content, destination.ToArray()));
        }

        /// <summary>Answers a question for blocks with an empty bitfield, and other requests with an empty result.</summary>
        /// <param name="packet">The request.</param>
        /// <param name="manifest">The manifest.</param>
        /// <param name="changes">What to tell about other peers.</param>
        /// <returns>The status and the result.</returns>
        private static (byte Status, byte[] Body) AnswerHave(Packet packet, DHTManifest manifest, SwarmChanges changes)
        {
            using var response = new Wire();
            if (packet.Kind == (byte)Operation.Have)
            {
                HaveMessage.WriteResponse(response, manifest, new Bitfield(manifest.BlockCount), changes);
            }
            return (ResponseStatus.Success, response.ToArray());
        }

        /// <summary>Asks for the blocks and other peers of a swarm.</summary>
        /// <param name="manifest">The manifest of the swarm's content.</param>
        /// <returns>The question.</returns>
        private static HaveRequest Exchange(DHTManifest manifest)
        {
            return new HaveRequest(HaveMode.BlocksAndPeers, manifest.InfoHash);
        }

        /// <summary>
        /// Creates loopback options with small blocks, whose downloads look for peers only once within the time of a test.
        /// </summary>
        /// <param name="transport">The only transport.</param>
        /// <returns>Independent node options.</returns>
        private static DHTNodeOptions SmallBlocks(DHTTransport transport)
        {
            var options = Options(transport);
            options.BlockSize = BlockSize;
            options.PeerRefreshInterval = TimeSpan.FromMinutes(10);
            return options;
        }

        /// <summary>Creates loopback options with small blocks and fast hole punching.</summary>
        /// <param name="transport">The only transport.</param>
        /// <returns>Independent node options.</returns>
        private static DHTNodeOptions PunchingOptions(DHTTransport transport)
        {
            var options = SmallBlocks(transport);
            options.ListenAddresses = new List<IPAddress> { IPAddress.Loopback };
            options.EnableNatTraversal = true;
            options.NatTraversalTimeout = TimeSpan.FromSeconds(3);
            options.NatPollInterval = TimeSpan.FromMilliseconds(75);
            return options;
        }

        /// <summary>Lists a scripted peer in the swarm index of a node, which therefore finds it without any other node.</summary>
        /// <param name="peer">The scripted peer.</param>
        /// <param name="node">The node.</param>
        /// <param name="manifest">The manifest of the swarm's content.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>Completion after the node listed the peer.</returns>
        private static async Task AnnounceAsync(ScriptedPeer peer, MajDHTNode node, DHTManifest manifest, CancellationToken token)
        {
            using var body = new Wire();
            AnnounceMessage.WriteRequest(body, manifest.InfoHash);
            var (status, _) = await peer.SendAsync(node.LocalPeer, Operation.Announce, body.ToArray(), token);
            Assert.Equal(ResponseStatus.Success, status);
        }
    }
}
