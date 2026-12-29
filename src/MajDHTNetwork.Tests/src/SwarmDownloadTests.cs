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
    /// <summary>Checks downloads from swarms whose peers are incomplete, slow, dishonest or late.</summary>
    public sealed class SwarmDownloadTests
    {
        /// <summary>The block size of the published content.</summary>
        private const int BlockSize = 1024;

        /// <summary>Two nodes that each hold one half complete each other after the node that published the content has left.</summary>
        /// <param name="transport">The only transport of the nodes.</param>
        /// <returns>Completion after both downloads.</returns>
        [Theory]
        [InlineData(DHTTransport.Tcp)]
        [InlineData(DHTTransport.Udp)]
        public async Task IncompletePeersCompleteEachOther(DHTTransport transport)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var content = Crypto.Random((BlockSize * 9) + 100);
            var (_, tree) = Describe(content, BlockSize);
            var stores = new[] { new GatedStore(), new GatedStore() };
            await using var first = new MajDHTNode(SmallBlocks(transport), contentStore: stores[0]);
            await using var second = new MajDHTNode(SmallBlocks(transport), contentStore: stores[1]);
            await Task.WhenAll(first.StartAsync(token), second.StartAsync(token));
            DHTManifest manifest;
            await using (var publisher = new MajDHTNode(SmallBlocks(transport)))
            {
                await publisher.StartAsync(token);
                manifest = await publisher.PublishAsync(new MemoryStream(content), token);
                foreach (var node in new[] { first, second })
                {
                    await node.JoinAsync(publisher.LocalPeer, token);
                    await node.DownloadAsync(manifest.InfoHash, new MemoryStream(), token);
                }
            }
            for (var index = 0; index < tree.Count; index++)
            {
                stores[index % 2].Lose(tree.LeafId(index));
                // A node notices that its store lost a block when it reads the block.
                var node = index % 2 == 0 ? first : second;
                await Assert.ThrowsAnyAsync<IOException>(() => node.ReadBlockAsync(manifest, node.LocalPeer, index, token));
            }
            await first.JoinAsync(second.LocalPeer, token);
            var destinations = new[] { new MemoryStream(), new MemoryStream() };
            await Task.WhenAll(first.DownloadAsync(manifest.InfoHash, destinations[0], token),
                second.DownloadAsync(manifest.InfoHash, destinations[1], token));
            Assert.True(BytesEqual(content, destinations[0].ToArray()));
            Assert.True(BytesEqual(content, destinations[1].ToArray()));
        }

        /// <summary>A peer that never answers for the last blocks does not delay the download, because another peer is asked too.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task OneSlowPeerDoesNotHoldUpTheEnd()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 8);
            var (_, tree) = Describe(content, BlockSize);
            var slowStore = new GatedStore();
            // UDP exchanges are independent, so the held blocks do not keep the slow peer from answering which blocks it has.
            var options = SmallBlocks(DHTTransport.Udp);
            options.RequestTimeout = TimeSpan.FromMinutes(1);
            await using var slow = new MajDHTNode(options, contentStore: slowStore);
            await using var fast = new MajDHTNode(options);
            await using var client = new MajDHTNode(options);
            await Task.WhenAll(slow.StartAsync(token), fast.StartAsync(token), client.StartAsync(token));
            await fast.JoinAsync(slow.LocalPeer, token);
            await client.JoinAsync(slow.LocalPeer, token);
            var manifest = await slow.PublishAsync(new MemoryStream(content), token);
            await fast.PublishAsync(new MemoryStream(content), token);
            for (var index = 0; index < tree.Count; index++)
            {
                slowStore.Hold(tree.LeafId(index));
            }
            using var destination = new MemoryStream();
            await client.DownloadAsync(manifest.InfoHash, destination, token);
            Assert.True(BytesEqual(content, destination.ToArray()));
        }

        /// <summary>A peer is asked again for its blocks while it is incomplete, and serves the ones it gained.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task NewBlocksOfIncompletePeersAreNoticed()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 5);
            var (manifest, tree) = Describe(content, BlockSize);
            await using var peer = new ScriptedPeer(IPAddress.Loopback);
            var blocks = new Bitfield(manifest.BlockCount);
            var isPremature = false;
            peer.Script((packet, source) =>
            {
                using var response = new Wire();
                if (packet.Kind == (byte)Operation.Have)
                {
                    HaveMessage.WriteResponse(response, manifest, blocks, Array.Empty<DHTPeer>());
                    // Each answer offers one block more than the one before.
                    blocks.Set(Math.Min(blocks.HeldCount, blocks.Count - 1), true);
                }
                else if (packet.Kind == (byte)Operation.Block)
                {
                    using var request = new Wire(packet.Body);
                    var index = BlockMessage.ReadRequest(request).Index;
                    isPremature |= !blocks.Has(index);
                    BlockMessage.WriteResponse(response, content.AsSpan(index * BlockSize, BlockSize), tree, index);
                }
                return (0, response.ToArray());
            });
            var options = SmallBlocks(DHTTransport.Tcp);
            options.HaveRefreshInterval = TimeSpan.FromMilliseconds(50);
            await using var client = await ClientOfAsync(options, peer, manifest, token);
            using var destination = new MemoryStream();
            await client.DownloadAsync(manifest.InfoHash, destination, token);
            Assert.True(BytesEqual(content, destination.ToArray()));
            Assert.False(isPremature, "A block must not be requested before the peer offers it.");
            Assert.True(peer.Received(Operation.Have) > manifest.BlockCount, "An incomplete peer must be asked repeatedly.");
        }

        /// <summary>A peer that sent a false block is not asked again, and the block comes from an honest peer.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task PeersSendingFalseBlocksAreBanned()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 32);
            var (manifest, tree) = Describe(content, BlockSize);
            var honestStore = new GatedStore();
            var options = SmallBlocks(DHTTransport.Tcp);
            options.RequestTimeout = TimeSpan.FromSeconds(10);
            options.PeerRefreshInterval = TimeSpan.FromMilliseconds(50);
            await using var liar = new ScriptedPeer(IPAddress.Loopback);
            liar.Script((packet, source) =>
            {
                using var response = new Wire();
                if (packet.Kind == (byte)Operation.Have)
                {
                    HaveMessage.WriteResponse(response, manifest, Bitfield.Full(manifest.BlockCount), Array.Empty<DHTPeer>());
                }
                else if (packet.Kind == (byte)Operation.Block)
                {
                    using var request = new Wire(packet.Body);
                    BlockMessage.WriteResponse(response, new byte[BlockSize], tree, BlockMessage.ReadRequest(request).Index);
                    honestStore.Release();
                }
                return (0, response.ToArray());
            });
            for (var index = 0; index < tree.Count; index++)
            {
                honestStore.Hold(tree.LeafId(index));
            }
            await using var honest = new MajDHTNode(options, contentStore: honestStore);
            await using var client = new MajDHTNode(options);
            await Task.WhenAll(honest.StartAsync(token), client.StartAsync(token));
            await honest.PublishAsync(new MemoryStream(content), token);
            await AnnounceAsync(liar, honest, manifest, token);
            await client.JoinAsync(honest.LocalPeer, token);
            using var destination = new MemoryStream();
            await client.DownloadAsync(manifest.InfoHash, destination, token);
            Assert.True(BytesEqual(content, destination.ToArray()));
            Assert.InRange(liar.Received(Operation.Block), 1, options.MaxBlockRequestsPerPeer);
        }

        /// <summary>A node that asks for the blocks of the content becomes a source of them although no lookup returns it.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task AskingPeersBecomeSources()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var seedStore = new GatedStore();
            var options = SmallBlocks(DHTTransport.Udp);
            options.RequestTimeout = TimeSpan.FromMinutes(1);
            await using var seed = new MajDHTNode(options, contentStore: seedStore);
            await using var client = new MajDHTNode(options);
            await using var hidden = new MajDHTNode(options);
            await Task.WhenAll(seed.StartAsync(token), client.StartAsync(token), hidden.StartAsync(token));
            await client.JoinAsync(seed.LocalPeer, token);
            var manifest = await seed.PublishAsync(new MemoryStream(content), token);
            await hidden.PublishAsync(new MemoryStream(content), token);
            seedStore.Hold(Describe(content, BlockSize).Tree.LeafId(2));
            using var destination = new MemoryStream();
            var download = client.DownloadAsync(manifest.InfoHash, destination, token);
            await PartialContentTests.WaitForBlocksAsync(hidden, client.LocalPeer, manifest, 1, token);
            await download;
            Assert.True(BytesEqual(content, destination.ToArray()));
        }

        /// <summary>A download whose only peer lacks a block keeps looking for others and finds one that joins later.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task LaterPeersAreFoundWhileWaiting()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 4);
            var store = new GatedStore();
            var options = SmallBlocks(DHTTransport.Udp);
            options.PeerRefreshInterval = TimeSpan.FromMilliseconds(100);
            await using var incomplete = new MajDHTNode(options, contentStore: store);
            await using var late = new MajDHTNode(options);
            await using var client = new MajDHTNode(options);
            await Task.WhenAll(incomplete.StartAsync(token), late.StartAsync(token), client.StartAsync(token));
            await client.JoinAsync(incomplete.LocalPeer, token);
            await late.JoinAsync(incomplete.LocalPeer, token);
            var manifest = await incomplete.PublishAsync(new MemoryStream(content), token);
            store.Lose(Describe(content, BlockSize).Tree.LeafId(1));
            using var destination = new MemoryStream();
            var download = client.DownloadAsync(manifest.InfoHash, destination, token);
            await PartialContentTests.WaitForBlocksAsync(late, client.LocalPeer, manifest, 3, token);
            Assert.False(download.IsCompleted, "Nobody has the last block yet.");
            await late.PublishAsync(new MemoryStream(content), token);
            await download;
            Assert.True(BytesEqual(content, destination.ToArray()));
        }

        /// <summary>A download fails once no new block arrived for the stall timeout, and its blocks are no longer served.</summary>
        /// <returns>Completion after the failure.</returns>
        [Fact]
        public async Task StalledDownloadsFail()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 3);
            var store = new GatedStore();
            var options = SmallBlocks(DHTTransport.Udp);
            options.DownloadStallTimeout = TimeSpan.FromSeconds(1);
            await using var seed = new MajDHTNode(options, contentStore: store);
            await using var client = new MajDHTNode(options);
            await Task.WhenAll(seed.StartAsync(token), client.StartAsync(token));
            await client.JoinAsync(seed.LocalPeer, token);
            var manifest = await seed.PublishAsync(new MemoryStream(content), token);
            store.Lose(Describe(content, BlockSize).Tree.LeafId(1));
            var started = DateTimeOffset.UtcNow;
            await Assert.ThrowsAnyAsync<IOException>(() => client.DownloadAsync(manifest.InfoHash, new MemoryStream(), token));
            Assert.InRange(DateTimeOffset.UtcNow - started, TimeSpan.FromSeconds(0.9), TimeSpan.FromSeconds(10));
            await Assert.ThrowsAnyAsync<IOException>(() => seed.ReadBlockAsync(manifest, client.LocalPeer, 0, token));
        }

        /// <summary>Blocks go to their places behind the current position of the destination, which ends up behind the content.</summary>
        /// <returns>Completion after the download.</returns>
        [Fact]
        public async Task ContentIsWrittenAtThePositionOfTheDestination()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var content = Crypto.Random((BlockSize * 6) + 1);
            await using var seed = new MajDHTNode(SmallBlocks(DHTTransport.Udp));
            await using var client = new MajDHTNode(SmallBlocks(DHTTransport.Udp));
            await Task.WhenAll(seed.StartAsync(token), client.StartAsync(token));
            await client.JoinAsync(seed.LocalPeer, token);
            var manifest = await seed.PublishAsync(new MemoryStream(content), token);
            using var destination = new MemoryStream();
            destination.Write(new byte[] { 1, 2, 3 });
            await client.DownloadAsync(manifest.InfoHash, destination, token);
            Assert.Equal(3 + content.Length, destination.Position);
            Assert.True(BytesEqual(new byte[] { 1, 2, 3 }, destination.ToArray().AsMemory(0, 3)));
            Assert.True(BytesEqual(content, destination.ToArray().AsMemory(3)));
        }

        /// <summary>A destination that cannot take blocks in arbitrary order is rejected before anything is requested.</summary>
        /// <returns>Completion after the rejection.</returns>
        [Fact]
        public async Task UnseekableDestinationsAreRejected()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            await using var node = new MajDHTNode(SmallBlocks(DHTTransport.Udp));
            await node.StartAsync(token);
            using var destination = new UnseekableStream();
            await Assert.ThrowsAsync<ArgumentException>(() => node.DownloadAsync(NodeHash(), destination, token));
        }

        /// <summary>Rejects download times outside their ranges.</summary>
        [Fact]
        public void DownloadTimesAreValidated()
        {
            var invalid = new List<DHTNodeOptions>
            {
                new DHTNodeOptions { DownloadStallTimeout = TimeSpan.FromMilliseconds(99) },
                new DHTNodeOptions { DownloadStallTimeout = TimeSpan.FromMinutes(61) },
                new DHTNodeOptions { HaveRefreshInterval = TimeSpan.FromMilliseconds(49) },
                new DHTNodeOptions { HaveRefreshInterval = TimeSpan.FromMinutes(6) },
                new DHTNodeOptions { PeerRefreshInterval = TimeSpan.Zero },
                new DHTNodeOptions { PeerRefreshInterval = TimeSpan.FromMinutes(61) }
            };
            foreach (var options in invalid)
            {
                Assert.ThrowsAny<ArgumentException>(() => options.Snapshot());
            }
        }

        /// <summary>Creates loopback options with small blocks.</summary>
        /// <param name="transport">The only transport.</param>
        /// <returns>Independent node options.</returns>
        private static DHTNodeOptions SmallBlocks(DHTTransport transport)
        {
            var options = Options(transport);
            options.BlockSize = BlockSize;
            options.RequestTimeout = TimeSpan.FromSeconds(2);
            return options;
        }

        /// <summary>Starts a node that finds a scripted peer as the only peer of a swarm, through a node that has no content.</summary>
        /// <param name="options">The options of the node.</param>
        /// <param name="peer">The scripted peer.</param>
        /// <param name="manifest">The manifest of its content.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>The node.</returns>
        private static async Task<MajDHTNode> ClientOfAsync(DHTNodeOptions options, ScriptedPeer peer, DHTManifest manifest, CancellationToken token)
        {
            var client = new MajDHTNode(options);
            await client.StartAsync(token);
            // The node lists the peer in its own swarm index, so it finds the peer without any other node.
            await AnnounceAsync(peer, client, manifest, token);
            return client;
        }

        /// <summary>Lists a scripted peer in a swarm.</summary>
        /// <param name="peer">The scripted peer.</param>
        /// <param name="node">The node that lists it.</param>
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

        /// <summary>A stream that can only be written in order.</summary>
        private sealed class UnseekableStream : MemoryStream
        {
            /// <inheritdoc />
            public override bool CanSeek => false;
        }
    }
}
