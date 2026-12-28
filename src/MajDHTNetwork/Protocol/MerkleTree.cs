using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>
    /// Stores a domain-separated Merkle tree in one contiguous owned node buffer. A tree is either built complete from all
    /// leaves or starts with only its root and learns the path of every authenticated block, after which it can prove that
    /// block to others. Instances are not synchronized.
    /// </summary>
    public sealed class MerkleTree
    {
        /// <summary>The nodes with levels packed from leaves to root; nodes a filling tree has not learned yet are zero.</summary>
        private readonly byte[] _nodes;
        /// <summary>The byte offset of each level.</summary>
        private readonly int[] _offsets;
        /// <summary>Gets the cached canonical root identifier.</summary>
        public string Root { get; }
        /// <summary>Gets the leaf count.</summary>
        public int Count { get; }

        /// <summary>Builds a complete tree from contiguous 32-byte leaf digests.</summary>
        /// <param name="leaves">At least one complete SHA-256 leaf digest.</param>
        /// <exception cref="ArgumentException">The input has no complete leaves.</exception>
        public MerkleTree(ReadOnlySpan<byte> leaves)
        {
            if (leaves.Length == 0 || (leaves.Length % 32) != 0)
            {
                throw new ArgumentException("Expected contiguous 32-byte Merkle leaves.", nameof(leaves));
            }
            Count = leaves.Length / 32;
            (_nodes, _offsets) = Allocate(Count);
            leaves.CopyTo(_nodes);
            var width = Count;
            for (var level = 1; level < _offsets.Length; level++)
            {
                var next = (width + 1) / 2;
                for (var index = 0; index < next; index++)
                {
                    Parent(Node(level - 1, index * 2), Node(level - 1, Math.Min((index * 2) + 1, width - 1)), Node(level, index));
                }
                width = next;
            }
            Root = Crypto.Hex(Node(_offsets.Length - 1, 0));
        }

        /// <summary>Starts a tree of which only the root is known, to be filled by <see cref="Add"/>.</summary>
        /// <param name="manifest">The trusted manifest that names the root and the leaf count.</param>
        /// <exception cref="ArgumentNullException">The manifest is null.</exception>
        public MerkleTree(DHTManifest manifest)
        {
            if (manifest == null)
            {
                throw new ArgumentNullException(nameof(manifest));
            }
            Count = manifest.BlockCount;
            Root = manifest.MerkleRoot;
            (_nodes, _offsets) = Allocate(Count);
            Crypto.ParseHash(Root, Node(_offsets.Length - 1, 0));
        }

        /// <summary>Allocates cleared nodes and computes where each level starts.</summary>
        /// <param name="count">The leaf count.</param>
        /// <returns>The node buffer and the byte offset of each level.</returns>
        private static (byte[] Nodes, int[] Offsets) Allocate(int count)
        {
            var offsets = new int[Depth(count) + 1];
            var total = 0;
            var width = count;
            for (var level = 0; level < offsets.Length; level++)
            {
                offsets[level] = total;
                total = checked(total + (width * 32));
                width = (width + 1) / 2;
            }
            return (new byte[total], offsets);
        }

        /// <summary>Counts the levels above the leaves, which is also the number of digests in a proof.</summary>
        /// <param name="count">The leaf count.</param>
        /// <returns>The depth, zero for a single leaf.</returns>
        private static int Depth(int count)
        {
            var depth = 0;
            for (; count > 1; count = (count + 1) / 2)
            {
                depth++;
            }
            return depth;
        }

        /// <summary>Gets the storage of one node.</summary>
        /// <param name="level">The level, zero for leaves.</param>
        /// <param name="index">The position within the level.</param>
        /// <returns>The 32 digest bytes.</returns>
        private Span<byte> Node(int level, int index)
        {
            return _nodes.AsSpan(_offsets[level] + (index * 32), 32);
        }

        /// <summary>Authenticates one block and learns its leaf, its siblings and its ancestors, so the tree can prove the block.</summary>
        /// <param name="manifest">The trusted manifest of the content.</param>
        /// <param name="index">The block index.</param>
        /// <param name="bytes">The raw block.</param>
        /// <param name="proof">The packed sibling digests that came with the block.</param>
        /// <exception cref="InvalidDataException">The geometry, proof or content is invalid; the tree is unchanged.</exception>
        /// <exception cref="ArgumentException">The manifest describes another tree.</exception>
        public void Add(DHTManifest manifest, int index, ReadOnlySpan<byte> bytes, ReadOnlySpan<byte> proof)
        {
            if (manifest.MerkleRoot != Root || manifest.BlockCount != Count)
            {
                throw new ArgumentException("The manifest describes another tree.", nameof(manifest));
            }
            Span<byte> leaf = stackalloc byte[32];
            Authenticate(manifest, index, bytes, proof, leaf);
            leaf.CopyTo(Node(0, index));
            var width = Count;
            for (var level = 0; level < _offsets.Length - 1; level++)
            {
                var sibling = proof.Slice(level * 32, 32);
                sibling.CopyTo(Node(level, Math.Min(index ^ 1, width - 1)));
                Combine(index, Node(level, index), sibling, Node(level + 1, index / 2));
                index /= 2;
                width = (width + 1) / 2;
            }
        }

        /// <summary>
        /// Writes the fewest digests from which <see cref="Restore"/> can rebuild and authenticate the paths of some blocks: per
        /// level from the leaves up, in order of position, the leaves of the blocks and those siblings on their paths that
        /// cannot be computed from the leaves.
        /// </summary>
        /// <param name="writer">The writer receiving one length-prefixed run of digests.</param>
        /// <param name="blocks">The blocks, all of which the tree has learned.</param>
        /// <exception cref="ArgumentException">The bitfield has another number of blocks.</exception>
        public void WritePaths(Wire writer, Bitfield blocks)
        {
            if (blocks.Count != Count)
            {
                throw new ArgumentException("The bitfield describes other content.", nameof(blocks));
            }
            using var digests = new Wire();
            var computed = Leaves(blocks);
            for (var level = 0; level < _offsets.Length; level++)
            {
                for (var index = 0; index < computed.Length; index++)
                {
                    if (IsStored(computed, level, index))
                    {
                        digests.PutRaw(Node(level, index));
                    }
                }
                computed = Parents(computed);
            }
            writer.Put(digests.WrittenSpan);
        }

        /// <summary>Rebuilds a tree that has learned some blocks from the digests <see cref="WritePaths"/> wrote.</summary>
        /// <param name="manifest">The trusted manifest, whose root authenticates every digest.</param>
        /// <param name="blocks">The blocks.</param>
        /// <param name="digests">The digests.</param>
        /// <returns>The tree, which can prove the blocks.</returns>
        /// <exception cref="ArgumentException">The bitfield has another number of blocks than the manifest.</exception>
        /// <exception cref="InvalidDataException">The digests do not belong to these blocks of the content.</exception>
        public static MerkleTree Restore(DHTManifest manifest, Bitfield blocks, ReadOnlySpan<byte> digests)
        {
            var tree = new MerkleTree(manifest);
            if (blocks.Count != tree.Count)
            {
                throw new ArgumentException("The bitfield describes other content.", nameof(blocks));
            }
            var computed = Leaves(blocks);
            for (var level = 0; level < tree._offsets.Length; level++)
            {
                for (var index = 0; index < computed.Length; index++)
                {
                    if (!IsStored(computed, level, index))
                    {
                        continue;
                    }
                    if (digests.Length < 32)
                    {
                        throw new InvalidDataException("Truncated Merkle paths.");
                    }
                    digests.Slice(0, 32).CopyTo(tree.Node(level, index));
                    digests = digests.Slice(32);
                }
                if (level < tree._offsets.Length - 1)
                {
                    tree.CombineLevel(level, computed);
                }
                computed = Parents(computed);
            }
            var root = Crypto.Hex(tree.Node(tree._offsets.Length - 1, 0));
            if (digests.Length != 0 || root != tree.Root)
            {
                throw new InvalidDataException("The Merkle paths do not belong to the content.");
            }
            return tree;
        }

        /// <summary>Computes the parents of the nodes that lie on the path of a block.</summary>
        /// <param name="level">The level of the nodes, which must not be the root.</param>
        /// <param name="computed">Which nodes of the level lie on the path of a block; their siblings must be known.</param>
        private void CombineLevel(int level, bool[] computed)
        {
            for (var index = 0; index < computed.Length; index += 2)
            {
                var sibling = Math.Min(index + 1, computed.Length - 1);
                if (computed[index] || computed[sibling])
                {
                    Parent(Node(level, index), Node(level, sibling), Node(level + 1, index / 2));
                }
            }
        }

        /// <summary>
        /// Checks whether the digest of a node must be stored to rebuild the paths of some blocks: a leaf on a path always, a
        /// higher node on a path never, and a node beside a path always.
        /// </summary>
        /// <param name="computed">Which nodes of the level lie on the path of a block.</param>
        /// <param name="level">The level.</param>
        /// <param name="index">The position within the level.</param>
        /// <returns>Whether the digest must be stored.</returns>
        private static bool IsStored(bool[] computed, int level, int index)
        {
            if (computed[index])
            {
                return level == 0;
            }
            var sibling = index ^ 1;
            return sibling < computed.Length && computed[sibling];
        }

        /// <summary>Marks the leaves of some blocks.</summary>
        /// <param name="blocks">The blocks.</param>
        /// <returns>For each leaf whether it belongs to one of the blocks.</returns>
        private static bool[] Leaves(Bitfield blocks)
        {
            var result = new bool[blocks.Count];
            for (var index = 0; index < result.Length; index++)
            {
                result[index] = blocks.Has(index);
            }
            return result;
        }

        /// <summary>Marks the nodes of the next level that lie on the path of a block.</summary>
        /// <param name="computed">Which nodes of the level below lie on the path of a block.</param>
        /// <returns>The same for the next level.</returns>
        private static bool[] Parents(bool[] computed)
        {
            var result = new bool[(computed.Length + 1) / 2];
            for (var index = 0; index < computed.Length; index++)
            {
                result[index / 2] |= computed[index];
            }
            return result;
        }

        /// <summary>Creates an owned leaf digest for callers needing retained storage.</summary>
        /// <param name="bytes">The raw block.</param>
        /// <returns>The 32-byte leaf.</returns>
        public static byte[] Leaf(ReadOnlySpan<byte> bytes)
        {
            var digest = new byte[32];
            Leaf(bytes, digest);
            return digest;
        }

        /// <summary>Hashes a domain byte and a borrowed block without concatenating the complete block or allocating a hash instance.</summary>
        /// <param name="bytes">The raw block.</param>
        /// <param name="destination">At least 32 writable digest bytes.</param>
        /// <exception cref="ArgumentException">The destination is too short.</exception>
        public static void Leaf(ReadOnlySpan<byte> bytes, Span<byte> destination)
        {
            Crypto.HashPrefixed(0, bytes, destination);
        }

        /// <summary>Hashes a branch using stack storage and the per-thread hash instance.</summary>
        /// <param name="left">The left digest.</param>
        /// <param name="right">The right digest.</param>
        /// <param name="destination">The output digest.</param>
        private static void Parent(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, Span<byte> destination)
        {
            Span<byte> input = stackalloc byte[65];
            input[0] = 1;
            left.CopyTo(input.Slice(1, 32));
            right.CopyTo(input.Slice(33, 32));
            Crypto.Hash(input, destination);
        }

        /// <summary>Hashes a node with its sibling in the order of their positions.</summary>
        /// <param name="index">The position of the node within its level.</param>
        /// <param name="digest">The node.</param>
        /// <param name="sibling">The sibling.</param>
        /// <param name="destination">The output digest, which may be the node itself.</param>
        private static void Combine(int index, ReadOnlySpan<byte> digest, ReadOnlySpan<byte> sibling, Span<byte> destination)
        {
            if ((index & 1) == 0)
            {
                Parent(digest, sibling, destination);
            }
            else
            {
                Parent(sibling, digest, destination);
            }
        }

        /// <summary>Appends one leaf to pooled metadata storage and returns its content-store identifier.</summary>
        /// <param name="writer">The contiguous leaf writer.</param>
        /// <param name="block">The borrowed raw block.</param>
        /// <returns>The lowercase leaf hash.</returns>
        public static string AppendLeaf(Wire writer, ReadOnlySpan<byte> block)
        {
            Span<byte> digest = stackalloc byte[32];
            Leaf(block, digest);
            writer.PutRaw(digest);
            return Crypto.Hex(digest);
        }

        /// <summary>Gets the storage identifier of one retained leaf.</summary>
        /// <param name="index">The index of a block the tree has learned.</param>
        /// <returns>The lowercase leaf digest.</returns>
        public string LeafId(int index)
        {
            return Crypto.Hex(Node(0, index));
        }

        /// <summary>Writes an authentication path directly into an operation buffer as one length-prefixed run of sibling digests.</summary>
        /// <param name="writer">The operation writer.</param>
        /// <param name="index">The index of a block the tree has learned.</param>
        public void WriteProof(Wire writer, int index)
        {
            writer.PutLong((_offsets.Length - 1) * 32);
            var width = Count;
            for (var level = 0; level < _offsets.Length - 1; level++)
            {
                writer.PutRaw(Node(level, Math.Min(index ^ 1, width - 1)));
                index /= 2;
                width = (width + 1) / 2;
            }
        }

        /// <summary>Creates one contiguous proof when a caller needs to retain it.</summary>
        /// <param name="index">The index of a block the tree has learned.</param>
        /// <returns>The packed sibling digests.</returns>
        public ReadOnlyMemory<byte> Proof(int index)
        {
            var proof = new byte[(_offsets.Length - 1) * 32];
            var width = Count;
            for (var level = 0; level < _offsets.Length - 1; level++)
            {
                Node(level, Math.Min(index ^ 1, width - 1)).CopyTo(proof.AsSpan(level * 32, 32));
                index /= 2;
                width = (width + 1) / 2;
            }
            return proof;
        }

        /// <summary>Checks exact block geometry before content hashing.</summary>
        /// <param name="manifest">The manifest.</param>
        /// <param name="index">The block index.</param>
        /// <param name="length">The returned block length.</param>
        /// <exception cref="InvalidDataException">The index or length differs from the manifest.</exception>
        private static void CheckGeometry(DHTManifest manifest, int index, int length)
        {
            if (index < 0 || index >= manifest.BlockCount || length != manifest.BlockLength(index))
            {
                throw new InvalidDataException("Block geometry differs from the manifest.");
            }
        }

        /// <summary>Reauthenticates a local block against its already verified leaf.</summary>
        /// <param name="manifest">The content geometry.</param>
        /// <param name="index">The index of a block the tree has learned.</param>
        /// <param name="bytes">The stored block.</param>
        /// <exception cref="InvalidDataException">The geometry or content differs from the tree.</exception>
        public void VerifyLocal(DHTManifest manifest, int index, ReadOnlySpan<byte> bytes)
        {
            CheckGeometry(manifest, index, bytes.Length);
            Span<byte> digest = stackalloc byte[32];
            Leaf(bytes, digest);
            if (!CryptographicOperations.FixedTimeEquals(digest, Node(0, index)))
            {
                throw new InvalidDataException("Stored content does not match its Merkle leaf.");
            }
        }

        /// <summary>Authenticates exact block length, position and a contiguous proof without intermediate digest arrays.</summary>
        /// <param name="manifest">The trusted manifest.</param>
        /// <param name="index">The requested block index.</param>
        /// <param name="bytes">The raw block.</param>
        /// <param name="proof">Packed 32-byte sibling digests.</param>
        /// <exception cref="InvalidDataException">The geometry, proof or content is invalid.</exception>
        public static void Verify(DHTManifest manifest, int index, ReadOnlySpan<byte> bytes, ReadOnlySpan<byte> proof)
        {
            Span<byte> leaf = stackalloc byte[32];
            Authenticate(manifest, index, bytes, proof, leaf);
        }

        /// <summary>Authenticates a block and returns its leaf, so that a caller that keeps the leaf need not hash the block again.</summary>
        /// <param name="manifest">The trusted manifest.</param>
        /// <param name="index">The requested block index.</param>
        /// <param name="bytes">The raw block.</param>
        /// <param name="proof">Packed 32-byte sibling digests.</param>
        /// <param name="leaf">Receives the 32-byte leaf digest.</param>
        /// <exception cref="InvalidDataException">The geometry, proof or content is invalid.</exception>
        private static void Authenticate(DHTManifest manifest, int index, ReadOnlySpan<byte> bytes, ReadOnlySpan<byte> proof, Span<byte> leaf)
        {
            CheckGeometry(manifest, index, bytes.Length);
            var levels = Depth(manifest.BlockCount);
            if (proof.Length != levels * 32)
            {
                throw new InvalidDataException("Invalid Merkle proof depth.");
            }
            Span<byte> digest = stackalloc byte[32];
            Span<byte> expected = stackalloc byte[32];
            Leaf(bytes, leaf);
            leaf.CopyTo(digest);
            var width = manifest.BlockCount;
            for (var level = 0; level < levels; level++)
            {
                var sibling = proof.Slice(level * 32, 32);
                // The last node of an odd level is paired with itself; any other sibling could never come from real content.
                var isUnpaired = (index ^ 1) >= width;
                if (isUnpaired && !sibling.SequenceEqual(digest))
                {
                    throw new InvalidDataException("Invalid Merkle proof for an unpaired node.");
                }
                Combine(index, digest, sibling, digest);
                index /= 2;
                width = (width + 1) / 2;
            }
            Crypto.ParseHash(manifest.MerkleRoot, expected);
            if (!CryptographicOperations.FixedTimeEquals(digest, expected))
            {
                throw new InvalidDataException("Block Merkle authentication failed.");
            }
        }
    }
}
