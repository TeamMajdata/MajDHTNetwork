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
    /// <summary>Exercises manifests, Merkle proofs and transfers at block boundaries.</summary>
    public sealed class MerkleTests
    {
        /// <summary>Verifies empty, partial, exact and odd-leaf files while rejecting tampered manifests and proofs.</summary>
        /// <param name="size">The number of source bytes at a Merkle geometry boundary.</param>
        /// <returns>Completion after the regression assertions and node cleanup.</returns>
        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(1024)]
        [InlineData(1025)]
        [InlineData(3072)]
        [InlineData(4097)]
        public async Task ManifestsAndProofsPreserveContentGeometry(int size)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(90));
            var token = deadline.Token;
            await using var node = new MajDHTNode(new DHTNodeOptions { BlockSize = 1024 });
            await node.StartAsync(token);
            var input = Crypto.Random(size);
            using var source = new MemoryStream(input);
            var manifest = await node.PublishAsync(source, cancellationToken: token);
            Assert.Equal(Describe(input, 1024).Manifest.InfoHash, manifest.InfoHash);
            using var leaves = new Wire();
            for (var index = 0; index < manifest.BlockCount; index++)
            {
                var block = await node.ReadBlockAsync(manifest, node.LocalPeer, index, cancellationToken: token);
                MerkleTree.AppendLeaf(leaves, block.Span);
            }
            var tree = new MerkleTree(leaves.WrittenSpan);
            Assert.True(tree.Root == manifest.MerkleRoot, "Merkle root must match for all geometry boundaries.");
            var first = await node.ReadBlockAsync(manifest, node.LocalPeer, 0, cancellationToken: token);
            MerkleTree.Verify(manifest, 0, first.Span, tree.Proof(0).Span);
            if (first.Length != 0)
            {
                var changed = first.ToArray();
                changed[0] ^= 1;
                Assert.ThrowsAny<InvalidDataException>(() => MerkleTree.Verify(manifest, 0, changed, tree.Proof(0).Span));
            }
            if (manifest.BlockCount > 1)
            {
                var proof = tree.Proof(0).ToArray();
                proof[0] ^= 1;
                Assert.ThrowsAny<InvalidDataException>(() => MerkleTree.Verify(manifest, 0, first.Span, proof));
                Assert.ThrowsAny<InvalidDataException>(() => MerkleTree.Verify(manifest, 1, first.Span, tree.Proof(0).Span));
            }
            using var downloaded = new MemoryStream();
            await node.DownloadAsync(manifest.InfoHash, downloaded, token);
            Assert.True(BytesEqual(input, downloaded.ToArray()), "Local download must preserve empty and boundary files.");
        }
    }
}
