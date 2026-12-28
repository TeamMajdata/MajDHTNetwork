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

        /// <summary>
        /// Fills trees block by block in random order: every learned block can be proven at once, and a filled tree equals the
        /// tree built from all leaves.
        /// </summary>
        /// <param name="blocks">The number of blocks, including single blocks and odd levels.</param>
        [Theory]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        [InlineData(5)]
        [InlineData(8)]
        [InlineData(13)]
        public void FilledTreesProveEveryLearnedBlock(int blocks)
        {
            var content = Crypto.Random((blocks * 1024) - 100);
            var (manifest, complete) = Describe(content, 1024);
            var tree = new MerkleTree(manifest);
            var order = new List<int>();
            for (var index = 0; index < blocks; index++)
            {
                order.Add(index);
            }
            Crypto.Shuffle(order);
            var learned = new List<int>();
            foreach (var added in order)
            {
                tree.Add(manifest, added, Block(content, manifest, added), complete.Proof(added).Span);
                learned.Add(added);
                foreach (var index in learned)
                {
                    MerkleTree.Verify(manifest, index, Block(content, manifest, index), tree.Proof(index).Span);
                    tree.VerifyLocal(manifest, index, Block(content, manifest, index));
                    Assert.Equal(complete.LeafId(index), tree.LeafId(index));
                }
            }
            for (var index = 0; index < blocks; index++)
            {
                Assert.True(BytesEqual(complete.Proof(index), tree.Proof(index)), "A filled tree must equal the complete tree.");
            }
        }

        /// <summary>Learns the single empty block of empty content.</summary>
        [Fact]
        public void EmptyContentFillsItsTree()
        {
            var manifest = Describe(ReadOnlySpan<byte>.Empty, 1024).Manifest;
            var tree = new MerkleTree(manifest);
            tree.Add(manifest, 0, ReadOnlySpan<byte>.Empty, ReadOnlySpan<byte>.Empty);
            tree.VerifyLocal(manifest, 0, ReadOnlySpan<byte>.Empty);
        }

        /// <summary>Refuses altered blocks, proofs and foreign manifests without changing what the tree already learned.</summary>
        [Fact]
        public void RejectedBlocksLeaveATreeUnchanged()
        {
            var content = Crypto.Random(4 * 1024);
            var (manifest, complete) = Describe(content, 1024);
            var tree = new MerkleTree(manifest);
            tree.Add(manifest, 0, Block(content, manifest, 0), complete.Proof(0).Span);
            var proof = complete.Proof(1).ToArray();
            proof[0] ^= 1;
            Assert.ThrowsAny<InvalidDataException>(() => tree.Add(manifest, 1, content.AsSpan(1024, 1024), proof));
            Assert.ThrowsAny<InvalidDataException>(() => tree.Add(manifest, 1, content.AsSpan(2048, 1024), complete.Proof(1).Span));
            Assert.ThrowsAny<InvalidDataException>(() => tree.Add(manifest, 4, content.AsSpan(0, 1024), complete.Proof(0).Span));
            var other = Describe(Crypto.Random(4 * 1024), 1024).Manifest;
            Assert.ThrowsAny<ArgumentException>(() => tree.Add(other, 0, content.AsSpan(0, 1024), complete.Proof(0).Span));
            Assert.True(BytesEqual(complete.Proof(0), tree.Proof(0)), "A rejected block must not alter learned nodes.");
        }

        /// <summary>
        /// Refuses a root under which the last node of an odd level has a sibling other than itself: no content has such a
        /// tree, and a node that accepted the block could not prove it to others.
        /// </summary>
        [Fact]
        public void UnpairedNodesMustBePairedWithThemselves()
        {
            var content = Crypto.Random(3 * 1024);
            var (genuine, complete) = Describe(content, 1024);
            var forged = Crypto.Random(32);
            var left = complete.Proof(2).ToArray().AsSpan(32, 32).ToArray();
            var right = Branch(MerkleTree.Leaf(content.AsSpan(2048, 1024)), forged);
            var manifest = new DHTManifest(genuine.Length, 1024, Crypto.Hex(Branch(left, right)));
            var proof = new byte[64];
            forged.CopyTo(proof, 0);
            left.CopyTo(proof, 32);
            Assert.ThrowsAny<InvalidDataException>(() => MerkleTree.Verify(manifest, 2, content.AsSpan(2048, 1024), proof));
            MerkleTree.Verify(genuine, 2, content.AsSpan(2048, 1024), complete.Proof(2).Span);
        }

        /// <summary>Gets one block of content.</summary>
        /// <param name="content">The content.</param>
        /// <param name="manifest">The manifest.</param>
        /// <param name="index">The block index.</param>
        /// <returns>The raw block.</returns>
        private static ReadOnlySpan<byte> Block(byte[] content, DHTManifest manifest, int index)
        {
            return content.AsSpan(index * manifest.BlockSize, manifest.BlockLength(index));
        }

        /// <summary>Hashes two nodes as the protocol does.</summary>
        /// <param name="left">The left digest.</param>
        /// <param name="right">The right digest.</param>
        /// <returns>The parent digest.</returns>
        private static byte[] Branch(byte[] left, byte[] right)
        {
            var input = new byte[65];
            input[0] = 1;
            left.CopyTo(input, 1);
            right.CopyTo(input, 33);
            return Crypto.Hash(input);
        }
    }
}
