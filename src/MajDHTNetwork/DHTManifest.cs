using System;
using System.IO;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>
    /// Describes immutable content: its length, its block size and the Merkle root of its blocks. The SHA-256 of the canonical
    /// encoding is the infohash, which alone identifies the content in the network and authenticates every byte of it.
    /// </summary>
    public sealed class DHTManifest
    {
        /// <summary>The longest describable content, 1 GiB.</summary>
        public const long MaxLength = 1024L * 1024 * 1024;
        /// <summary>The smallest block size.</summary>
        public const int MinBlockSize = 1024;
        /// <summary>The largest block size.</summary>
        public const int MaxBlockSize = 32768;
        /// <summary>The most blocks one manifest can describe, which bounds the bitfield of a peer to 32 KiB.</summary>
        public const int MaxBlocks = 262144;
        /// <summary>The maximum accepted length of an encoded manifest.</summary>
        public const int MaxEncodedLength = 96;
        /// <summary>The canonical encoding.</summary>
        private readonly byte[] _encoded;

        /// <summary>Gets the lowercase SHA-256 of the canonical encoding, which is also the routing identifier of the content.</summary>
        public string InfoHash { get; }
        /// <summary>Gets the complete content length in bytes.</summary>
        public long Length { get; }
        /// <summary>Gets the length of every block except a shorter last one.</summary>
        public int BlockSize { get; }
        /// <summary>Gets the block count, including one empty block for empty content.</summary>
        public int BlockCount { get; }
        /// <summary>Gets the lowercase domain-separated Merkle root of the blocks.</summary>
        public string MerkleRoot { get; }
        /// <summary>Gets the canonical encoding without copying it.</summary>
        public ReadOnlySpan<byte> Encoded => _encoded;

        /// <summary>Describes content.</summary>
        /// <param name="length">The complete content length in bytes.</param>
        /// <param name="blockSize">The block size in bytes.</param>
        /// <param name="merkleRoot">The lowercase Merkle root of the blocks, as <see cref="MerkleTree.Root"/> gives it.</param>
        /// <exception cref="ArgumentException">The length, block size, block count or root is outside the protocol limits.</exception>
        public DHTManifest(long length, int blockSize, string merkleRoot)
        {
            var hasInvalidSize = length < 0 || length > MaxLength || blockSize < MinBlockSize || blockSize > MaxBlockSize;
            if (hasInvalidSize || (length + blockSize - 1) / blockSize > MaxBlocks)
            {
                throw new ArgumentException("The content length or block size is outside the protocol limits.");
            }
            using var writer = new Wire();
            writer.Put(ProtocolTags.Manifest);
            writer.PutLong(length);
            writer.PutLong(blockSize);
            writer.PutDigest(merkleRoot);
            _encoded = writer.ToArray();
            Length = length;
            BlockSize = blockSize;
            BlockCount = Math.Max(1, (int)((length + blockSize - 1) / blockSize));
            MerkleRoot = merkleRoot;
            InfoHash = Crypto.Hex(Crypto.Hash(_encoded));
        }

        /// <summary>Gets the exact length of one block.</summary>
        /// <param name="index">The block index.</param>
        /// <returns>The block length in bytes.</returns>
        /// <exception cref="ArgumentOutOfRangeException">The index is outside the content.</exception>
        public int BlockLength(int index)
        {
            if (index < 0 || index >= BlockCount)
            {
                throw new ArgumentOutOfRangeException(nameof(index));
            }
            return (int)Math.Min(BlockSize, Length - ((long)index * BlockSize));
        }

        /// <summary>Exports the canonical encoding for application persistence or sharing.</summary>
        /// <returns>An owned copy.</returns>
        public byte[] ToBytes()
        {
            return (byte[])_encoded.Clone();
        }

        /// <summary>Decodes a canonical manifest; the caller compares its infohash with the one it trusts.</summary>
        /// <param name="encoded">The complete canonical encoding.</param>
        /// <returns>The manifest.</returns>
        /// <exception cref="InvalidDataException">The encoding is malformed or describes content outside the protocol limits.</exception>
        public static DHTManifest Parse(ReadOnlySpan<byte> encoded)
        {
            if (encoded.Length > MaxEncodedLength)
            {
                throw new InvalidDataException("Oversized manifest.");
            }
            using var reader = new Wire(encoded.ToArray());
            if (!reader.Tag(ProtocolTags.Manifest))
            {
                throw new InvalidDataException("Unsupported manifest version.");
            }
            var length = reader.Long();
            var blockSize = reader.Long();
            var merkleRoot = reader.Digest();
            reader.End();
            if (blockSize < MinBlockSize || blockSize > MaxBlockSize)
            {
                throw new InvalidDataException("Invalid manifest block size.");
            }
            try
            {
                return new DHTManifest(length, (int)blockSize, merkleRoot);
            }
            catch (ArgumentException exception)
            {
                throw new InvalidDataException("Invalid manifest geometry.", exception);
            }
        }
    }
}
