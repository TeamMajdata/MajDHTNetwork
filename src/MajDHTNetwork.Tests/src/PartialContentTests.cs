#nullable enable

using System;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks that nodes offer and serve exactly the blocks they hold.</summary>
    public sealed class PartialContentTests
    {
        /// <summary>The block size of the published content.</summary>
        private const int BlockSize = 1024;

        /// <summary>A node in the middle of a download already offers its verified blocks, with valid proofs, to a third node.</summary>
        /// <returns>Completion after the download ended.</returns>
        [Fact]
        public async Task DownloadingNodesServeTheirVerifiedBlocks()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var store = new GatedStore();
            await using var seed = new MajDHTNode(PatientOptions(), contentStore: store);
            await using var downloader = new MajDHTNode(PatientOptions());
            await using var third = new MajDHTNode(PatientOptions());
            await Task.WhenAll(seed.StartAsync(token), downloader.StartAsync(token), third.StartAsync(token));
            await downloader.JoinAsync(seed.LocalPeer, token);
            var content = Crypto.Random((BlockSize * 4) + 10);
            var (expected, tree) = Describe(content, BlockSize);
            store.Hold(tree.LeafId(3));
            using var source = new MemoryStream(content);
            var manifest = await seed.PublishAsync(source, token);
            Assert.Equal(expected.InfoHash, manifest.InfoHash);

            using var destination = new MemoryStream();
            var download = downloader.DownloadAsync(manifest.InfoHash, destination, token);
            var held = await WaitForBlocksAsync(third, downloader.LocalPeer, manifest, 4, token);
            Assert.False(held.Has(3), "A block that has not arrived must not be offered.");
            Assert.False(download.IsCompleted, "The download must still wait for the held block.");
            var last = await third.ReadBlockAsync(manifest, downloader.LocalPeer, 4, token);
            Assert.True(BytesEqual(content.AsMemory(BlockSize * 4), last), "A partial copy must serve verified blocks.");
            await Assert.ThrowsAnyAsync<IOException>(() => third.ReadBlockAsync(manifest, downloader.LocalPeer, 3, token));

            store.Release();
            await download;
            Assert.True(BytesEqual(content, destination.ToArray()));
            Assert.True((await HaveAsync(third, downloader.LocalPeer, manifest, token)).IsComplete, "A finished download must offer every block.");
        }

        /// <summary>A failed download takes the partial copy back.</summary>
        /// <returns>Completion after the cancelled download.</returns>
        [Fact]
        public async Task CancelledDownloadsStopServingTheirBlocks()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var store = new GatedStore();
            await using var seed = new MajDHTNode(PatientOptions(), contentStore: store);
            await using var downloader = new MajDHTNode(PatientOptions());
            await using var third = new MajDHTNode(PatientOptions());
            await Task.WhenAll(seed.StartAsync(token), downloader.StartAsync(token), third.StartAsync(token));
            await downloader.JoinAsync(seed.LocalPeer, token);
            var content = Crypto.Random(BlockSize * 3);
            store.Hold(Describe(content, BlockSize).Tree.LeafId(2));
            using var source = new MemoryStream(content);
            var manifest = await seed.PublishAsync(source, token);
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            var download = downloader.DownloadAsync(manifest.InfoHash, new MemoryStream(), cancellation.Token);
            await WaitForBlocksAsync(third, downloader.LocalPeer, manifest, 2, token);
            await Assert.ThrowsAnyAsync<InvalidOperationException>(() => downloader.DownloadAsync(manifest.InfoHash, new MemoryStream(), token));
            cancellation.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => download);
            await Assert.ThrowsAnyAsync<IOException>(() => third.ReadBlockAsync(manifest, downloader.LocalPeer, 0, token));
        }

        /// <summary>A block the content store lost is no longer offered until the content is published again.</summary>
        /// <returns>Completion after the block was offered again.</returns>
        [Fact]
        public async Task LostBlocksAreNoLongerOffered()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var store = new GatedStore();
            await using var seed = new MajDHTNode(PatientOptions(), contentStore: store);
            await using var reader = new MajDHTNode(PatientOptions());
            await Task.WhenAll(seed.StartAsync(token), reader.StartAsync(token));
            var content = Crypto.Random(BlockSize * 3);
            var manifest = await seed.PublishAsync(new MemoryStream(content), token);
            store.Lose(Describe(content, BlockSize).Tree.LeafId(1));
            await Assert.ThrowsAnyAsync<IOException>(() => reader.ReadBlockAsync(manifest, seed.LocalPeer, 1, token));
            var held = await HaveAsync(reader, seed.LocalPeer, manifest, token);
            Assert.True(held.HeldCount == 2 && !held.Has(1), "Only the lost block must disappear from the bitfield.");
            await seed.PublishAsync(new MemoryStream(content), token);
            Assert.True((await HaveAsync(reader, seed.LocalPeer, manifest, token)).IsComplete);
            Assert.True(BytesEqual(content.AsMemory(BlockSize, BlockSize), await reader.ReadBlockAsync(manifest, seed.LocalPeer, 1, token)));
        }

        /// <summary>
        /// Creates loopback options with small blocks and a timeout that outlasts a held block. UDP exchanges are independent,
        /// whereas a TCP session answers one request at a time, so there a held block would also hold the blocks after it.
        /// </summary>
        /// <returns>Independent node options.</returns>
        private static DHTNodeOptions PatientOptions()
        {
            var options = Options(DHTTransport.Udp);
            options.BlockSize = BlockSize;
            options.RequestTimeout = TimeSpan.FromSeconds(10);
            return options;
        }

        /// <summary>Polls a peer until it offers a number of blocks.</summary>
        /// <param name="asker">The asking node.</param>
        /// <param name="peer">The peer.</param>
        /// <param name="manifest">The manifest.</param>
        /// <param name="count">The expected number of blocks.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>The offered blocks.</returns>
        /// <exception cref="OperationCanceledException">The peer did not offer the blocks in time.</exception>
        internal static async Task<Bitfield> WaitForBlocksAsync(MajDHTNode asker, DHTPeer peer, DHTManifest manifest, int count, CancellationToken token)
        {
            while (true)
            {
                try
                {
                    var blocks = await HaveAsync(asker, peer, manifest, token);
                    if (blocks.HeldCount >= count)
                    {
                        return blocks;
                    }
                }
                catch (IOException)
                {
                    // The peer has not learned the manifest yet.
                }
                await Task.Delay(50, token);
            }
        }

        /// <summary>Asks a peer which blocks it offers.</summary>
        /// <param name="asker">The asking node.</param>
        /// <param name="peer">The peer.</param>
        /// <param name="manifest">The manifest.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>The offered blocks.</returns>
        private static async Task<Bitfield> HaveAsync(MajDHTNode asker, DHTPeer peer, DHTManifest manifest, CancellationToken token)
        {
            return (await asker.HaveAsync(peer, new HaveRequest(HaveMode.Blocks, manifest.InfoHash), token)).Blocks;
        }
    }
}
