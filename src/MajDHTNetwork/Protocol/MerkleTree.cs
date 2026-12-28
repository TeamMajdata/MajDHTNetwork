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
