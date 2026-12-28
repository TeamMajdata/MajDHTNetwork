#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks that interrupted downloads continue where they stopped.</summary>
    public sealed class DownloadResumeTests
    {
        /// <summary>The block size of the published content.</summary>
        private const int BlockSize = 1024;
        /// <summary>The number of blocks of the published content, the last of which is shorter.</summary>
        private const int BlockCount = 10;
        /// <summary>The blocks the seed holds back until its store is released.</summary>
        private static readonly int[] s_heldBack = { 3, 8, 9 };

        /// <summary>
        /// A download resumed on a new node requests only the blocks it lacks: those that never arrived and one that was altered
        /// in the destination meanwhile.
        /// </summary>
        /// <returns>Completion after the resumed download.</returns>
        [Fact]
        public async Task ResumedDownloadsRequestOnlyMissingAndAlteredBlocks()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var content = Crypto.Random((BlockSize * BlockCount) - 100);
            var tree = Describe(content, BlockSize).Tree;
            var store = new GatedStore();
            await using var seed = new MajDHTNode(PatientOptions(), contentStore: store);
            await seed.StartAsync(token);
            var manifest = await seed.PublishAsync(new MemoryStream(content), token);
            using var destination = new MemoryStream();
            var state = await InterruptAsync(seed, store, tree, destination, manifest, token);
            store.Release();
            store.TakeReads();
            const int Altered = 5;
            destination.GetBuffer()[(Altered * BlockSize) + 7] ^= 1;

            await using var node = new MajDHTNode(PatientOptions());
            await node.StartAsync(token);
            await node.JoinAsync(seed.LocalPeer, token);
            destination.Position = 0;
            await using var download = node.StartDownload(manifest.InfoHash, destination, state);
            Assert.Equal(manifest.InfoHash, (await download.Completion).InfoHash);
            Assert.True(BytesEqual(content, destination.ToArray()));
            Assert.Equal(BlockCount, download.CompletedBlocks);
            var expected = new HashSet<string> { tree.LeafId(Altered) };
            foreach (var index in s_heldBack)
            {
                expected.Add(tree.LeafId(index));
            }
            Assert.True(expected.SetEquals(store.TakeReads()), "Only missing and altered blocks may be requested.");
        }

        /// <summary>A truncated destination only costs the blocks it lost, and the intact ones are served before any peer is found.</summary>
        /// <returns>Completion after the resumed node was stopped.</returns>
        [Fact]
        public async Task IntactBlocksAreServedAtOnce()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var content = Crypto.Random((BlockSize * BlockCount) - 100);
            var store = new GatedStore();
            DHTManifest manifest;
            byte[] state;
            using var destination = new MemoryStream();
            await using (var seed = new MajDHTNode(PatientOptions(), contentStore: store))
            {
                await seed.StartAsync(token);
                manifest = await seed.PublishAsync(new MemoryStream(content), token);
                state = await InterruptAsync(seed, store, Describe(content, BlockSize).Tree, destination, manifest, token);
            }
            destination.SetLength((BlockSize * 7) + 1);
            await using var node = new MajDHTNode(PatientOptions());
            await using var reader = new MajDHTNode(PatientOptions());
            await Task.WhenAll(node.StartAsync(token), reader.StartAsync(token));
            destination.Position = 0;
            await using var download = node.StartDownload(manifest.InfoHash, destination, state);
            // Of the first seven blocks, only block 3 was held back.
            var held = await PartialContentTests.WaitForBlocksAsync(reader, node.LocalPeer, manifest, 6, token);
            Assert.True(held.HeldCount == 6 && !held.Has(3) && !held.Has(7));
            Assert.Equal(manifest.InfoHash, download.Manifest!.InfoHash);
            Assert.Equal(6, download.CompletedBlocks);
            var block = await reader.ReadBlockAsync(manifest, node.LocalPeer, 6, token);
            Assert.True(BytesEqual(content.AsMemory(6 * BlockSize, BlockSize), block));
            Assert.False(download.Completion.IsCompleted);
        }

        /// <summary>The state of a finished download needs no peer at all, whatever store the resuming node has.</summary>
        /// <returns>Completion after the resumed download.</returns>
        [Fact]
        public async Task FinishedDownloadsResumeWithoutPeers()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var content = Crypto.Random(BlockSize * 3);
            await using var first = new MajDHTNode(PatientOptions());
            await using var second = new MajDHTNode(PatientOptions());
            await Task.WhenAll(first.StartAsync(token), second.StartAsync(token));
            var manifest = await first.PublishAsync(new MemoryStream(content), token);
            using var destination = new MemoryStream();
            byte[] state;
            await using (var download = first.StartDownload(manifest.InfoHash, destination))
            {
                await download.Completion;
                state = await download.ExportStateAsync(token);
            }
            Assert.Equal(content.Length, destination.Position);
            destination.Position = 0;
            await using var resumed = second.StartDownload(manifest.InfoHash, destination, state);
            await resumed.Completion;
            Assert.Equal(content.Length, destination.Position);
            Assert.True(BytesEqual(content, destination.ToArray()));
            Assert.True(BytesEqual(content.AsMemory(0, BlockSize), await first.ReadBlockAsync(manifest, second.LocalPeer, 0, token)));
        }

        /// <summary>Downloads that never learned the manifest have no state, and stopping one twice is harmless.</summary>
        /// <returns>Completion after the failed download was disposed.</returns>
        [Fact]
        public async Task DownloadsWithoutManifestHaveNoState()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            await using var node = new MajDHTNode(PatientOptions());
            await node.StartAsync(token);
            var download = node.StartDownload(NodeHash(), new MemoryStream());
            await Assert.ThrowsAnyAsync<IOException>(() => download.Completion);
            Assert.True(download.Manifest == null && download.BlockCount == 0 && download.CompletedBlocks == 0);
            await Assert.ThrowsAnyAsync<InvalidOperationException>(() => download.ExportStateAsync(token));
            await download.DisposeAsync();
            await download.DisposeAsync();
        }

        /// <summary>Unusable arguments are rejected before the download starts.</summary>
        /// <returns>Completion after the rejections.</returns>
        [Fact]
        public async Task UnusableArgumentsAreRejected()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var state = Array.Empty<byte>();
            await using var node = new MajDHTNode(PatientOptions());
            Assert.ThrowsAny<InvalidOperationException>(() => node.StartDownload(NodeHash(), new MemoryStream()));
            await node.StartAsync(token);
            Assert.ThrowsAny<ArgumentException>(() => node.StartDownload("not-a-hash", new MemoryStream()));
            Assert.ThrowsAny<ArgumentException>(() => node.StartDownload(NodeHash(), new MemoryStream(Array.Empty<byte>(), writable: false)));
            Assert.ThrowsAny<ArgumentException>(() => node.StartDownload(NodeHash(), new WriteOnlyStream(), state));
            Assert.ThrowsAny<InvalidDataException>(() => node.StartDownload(NodeHash(), new MemoryStream(), state));
        }

        /// <summary>Downloads everything the seed does not hold back, exports the state and stops the node.</summary>
        /// <param name="seed">The running seed.</param>
        /// <param name="store">The store of the seed.</param>
        /// <param name="tree">The Merkle tree of the content.</param>
        /// <param name="destination">The destination.</param>
        /// <param name="manifest">The manifest.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>The exported state.</returns>
        private static async Task<byte[]> InterruptAsync(MajDHTNode seed, GatedStore store, MerkleTree tree, Stream destination,
            DHTManifest manifest, CancellationToken token)
        {
            foreach (var index in s_heldBack)
            {
                store.Hold(tree.LeafId(index));
            }
            var options = PatientOptions();
            options.MaxBlockRequestsPerPeer = BlockCount;
            options.MaxConcurrentBlockRequests = BlockCount;
            await using var node = new MajDHTNode(options);
            await node.StartAsync(token);
            await node.JoinAsync(seed.LocalPeer, token);
            var download = node.StartDownload(manifest.InfoHash, destination);
            while (download.CompletedBlocks < BlockCount - s_heldBack.Length)
            {
                await Task.Delay(10, token);
            }
            Assert.Equal(BlockCount, download.BlockCount);
            await download.DisposeAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => download.Completion);
            return await download.ExportStateAsync(token);
        }

        /// <summary>Creates loopback options with small blocks and a timeout that outlasts a held block over independent UDP exchanges.</summary>
        /// <returns>Independent node options.</returns>
        private static DHTNodeOptions PatientOptions()
        {
            var options = Options(DHTTransport.Udp);
            options.BlockSize = BlockSize;
            options.RequestTimeout = TimeSpan.FromSeconds(10);
            return options;
        }

        /// <summary>A stream that cannot be read.</summary>
        private sealed class WriteOnlyStream : MemoryStream
        {
            /// <inheritdoc />
            public override bool CanRead => false;
        }
    }
}
