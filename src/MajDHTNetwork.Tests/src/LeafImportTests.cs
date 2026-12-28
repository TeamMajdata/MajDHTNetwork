#nullable enable

using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>
    /// Checks serving content from persisted Merkle leaves instead of reading it: resuming files after a restart, and the
    /// checks that keep the leaves consistent with the manifest.
    /// </summary>
    public sealed class LeafImportTests
    {
        /// <summary>The block size of the loopback test options.</summary>
        private const int BlockSize = 16384;

        /// <summary>Resumes serving a file after a restart from its persisted leaves and the blocks kept by the content store.</summary>
        /// <returns>Completion after the resumed file was downloaded.</returns>
        [Fact]
        public async Task PublishFromLeavesResumesServingAfterARestart()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var identity = new DHTIdentity();
            var store = new MemoryDHTContentStore();
            var content = Crypto.Random((BlockSize * 2) + 17);
            DHTManifest manifest;
            await using (var publisher = new MajDHTNode(Options(DHTTransport.Tcp), identity, store))
            {
                await publisher.StartAsync(token);
                manifest = await publisher.PublishAsync(new MemoryStream(content), cancellationToken: token);
            }
            // The restarted node keeps its identity and block store but no registration, so it re-registers from the persisted leaves.
            await using var restarted = new MajDHTNode(Options(DHTTransport.Tcp), identity, store);
            await using var reader = new MajDHTNode(Options(DHTTransport.Tcp));
            await Task.WhenAll(restarted.StartAsync(token), reader.StartAsync(token));
            await reader.JoinAsync(restarted.LocalPeer, token);
            await Assert.ThrowsAnyAsync<IOException>(() => reader.ReadBlockAsync(manifest, restarted.LocalPeer, 0, cancellationToken: token));
            Assert.True(await restarted.PublishAsync(manifest, LeavesOf(content), token) > 0, "Publishing must announce the restarted node.");
            Assert.True(BytesEqual(content.AsMemory(BlockSize * 2), await reader.ReadBlockAsync(manifest, restarted.LocalPeer, 2, cancellationToken: token)));
            using var destination = new MemoryStream();
            await reader.DownloadAsync(manifest.InfoHash, destination, token);
            Assert.True(BytesEqual(content, destination.ToArray()));
        }

        /// <summary>Accepts leaves without checking the stored blocks, so a missing block fails only the requests for it.</summary>
        /// <returns>Completion after the served and the refused block reads.</returns>
        [Fact]
        public async Task PublishFromLeavesLeavesMissingBlocksToLaterRequests()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var mirrorStore = new MemoryDHTContentStore();
            await using var publisher = new MajDHTNode(Options(DHTTransport.Tcp));
            await using var mirror = new MajDHTNode(Options(DHTTransport.Tcp), contentStore: mirrorStore);
            await using var reader = new MajDHTNode(Options(DHTTransport.Tcp));
            await Task.WhenAll(publisher.StartAsync(token), mirror.StartAsync(token), reader.StartAsync(token));
            await mirror.JoinAsync(publisher.LocalPeer, token);
            await reader.JoinAsync(publisher.LocalPeer, token);
            var content = Crypto.Random(BlockSize + 1);
            var manifest = await publisher.PublishAsync(new MemoryStream(content), cancellationToken: token);
            // Only the first block is in the mirror's store; publishing from leaves still registers the complete tree.
            await mirrorStore.PutAsync(Crypto.Hex(MerkleTree.Leaf(content.AsSpan(0, BlockSize))), content.AsMemory(0, BlockSize), token);
            Assert.True(await mirror.PublishAsync(manifest, LeavesOf(content), token) > 0, "Publishing must announce the mirror.");
            Assert.True(publisher.StopProviding(manifest.InfoHash));
            Assert.True(BytesEqual(content.AsMemory(0, BlockSize), await reader.ReadBlockAsync(manifest, mirror.LocalPeer, 0, cancellationToken: token)));
            await Assert.ThrowsAnyAsync<IOException>(() => reader.ReadBlockAsync(manifest, mirror.LocalPeer, 1, cancellationToken: token));
        }

        /// <summary>Rejects leaves that do not reproduce the block count or Merkle root of the manifest, and malformed arguments.</summary>
        /// <returns>Completion after every rejected call.</returns>
        [Fact]
        public async Task PublishFromLeavesRejectsLeavesThatDifferFromTheManifest()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            await using var publisher = new MajDHTNode(Options(DHTTransport.Tcp));
            await using var mirror = new MajDHTNode(Options(DHTTransport.Tcp));
            await using var reader = new MajDHTNode(Options(DHTTransport.Tcp));
            await Task.WhenAll(publisher.StartAsync(token), mirror.StartAsync(token), reader.StartAsync(token));
            await mirror.JoinAsync(publisher.LocalPeer, token);
            await reader.JoinAsync(publisher.LocalPeer, token);
            var content = Crypto.Random((BlockSize * 2) + 17);
            var manifest = await publisher.PublishAsync(new MemoryStream(content), cancellationToken: token);
            var leaves = LeavesOf(content);
            var altered = (byte[])leaves.Clone();
            altered[40] ^= 1;
            await Assert.ThrowsAnyAsync<InvalidDataException>(() => mirror.PublishAsync(manifest, altered, token));
            await Assert.ThrowsAnyAsync<InvalidDataException>(() => mirror.PublishAsync(manifest, leaves.AsMemory(0, 64), token));
            var longer = new byte[leaves.Length + 32];
            leaves.CopyTo(longer, 0);
            await Assert.ThrowsAnyAsync<InvalidDataException>(() => mirror.PublishAsync(manifest, longer, token));
            await Assert.ThrowsAnyAsync<InvalidDataException>(() => mirror.PublishAsync(manifest, Array.Empty<byte>(), token));
            await Assert.ThrowsAnyAsync<InvalidDataException>(() => mirror.PublishAsync(manifest, leaves.AsMemory(0, 33), token));
            await Assert.ThrowsAnyAsync<ArgumentNullException>(() => mirror.PublishAsync(null!, leaves, token));
            // No rejected call registered anything, and the correct leaves are still accepted afterwards.
            await Assert.ThrowsAnyAsync<IOException>(() => reader.ReadBlockAsync(manifest, mirror.LocalPeer, 0, cancellationToken: token));
            Assert.True(await mirror.PublishAsync(manifest, leaves, token) > 0, "Correct leaves must be accepted after rejected ones.");
        }

        /// <summary>Refuses content beyond the leaf quota and content that would overfill the local Merkle metadata.</summary>
        /// <returns>Completion after the refused calls.</returns>
        [Fact]
        public async Task PublishFromLeavesRespectsTheLeafQuota()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var limitedOptions = Options(DHTTransport.Tcp);
            limitedOptions.MaxLocalLeaves = 3;
            await using var publisher = new MajDHTNode(Options(DHTTransport.Tcp));
            await using var limited = new MajDHTNode(limitedOptions);
            await Task.WhenAll(publisher.StartAsync(token), limited.StartAsync(token));
            await limited.JoinAsync(publisher.LocalPeer, token);
            var large = Crypto.Random((BlockSize * 3) + 1);
            var fourBlocks = await publisher.PublishAsync(new MemoryStream(large), cancellationToken: token);
            await Assert.ThrowsAnyAsync<InvalidDataException>(() => limited.PublishAsync(fourBlocks, LeavesOf(large), token));
            var first = Crypto.Random(BlockSize * 2);
            var second = Crypto.Random(BlockSize * 2);
            var firstPair = await publisher.PublishAsync(new MemoryStream(first), cancellationToken: token);
            var secondPair = await publisher.PublishAsync(new MemoryStream(second), cancellationToken: token);
            Assert.True(await limited.PublishAsync(firstPair, LeavesOf(first), token) > 0, "Two leaves must fit a quota of three.");
            await Assert.ThrowsAnyAsync<IOException>(() => limited.PublishAsync(secondPair, LeavesOf(second), token));
        }

        /// <summary>Computes the leaves of content at the test block size, as an application persisting them next to its files would.</summary>
        /// <param name="content">The complete content.</param>
        /// <returns>The concatenated 32-byte leaf digests in block order.</returns>
        private static byte[] LeavesOf(byte[] content)
        {
            using var leaves = new Wire();
            var offset = 0;
            do
            {
                var count = Math.Min(BlockSize, content.Length - offset);
                MerkleTree.AppendLeaf(leaves, content.AsSpan(offset, count));
                offset += count;
            }
            while (offset < content.Length);
            return leaves.WrittenSpan.ToArray();
        }
    }
}
