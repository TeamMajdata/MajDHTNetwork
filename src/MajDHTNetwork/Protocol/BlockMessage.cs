using System;
using System.IO;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>
    /// Encodes the Block operation: the request is an infohash and a block index; the result is the raw block followed by the
    /// contiguous sibling digests of its Merkle proof, which the requester verifies against its own manifest.
    /// </summary>
    public static class BlockMessage
    {
        /// <summary>The maximum proof depth, which covers <see cref="DHTManifest.MaxBlocks"/> blocks.</summary>
        public const int MaxProofDepth = 18;

        /// <summary>Writes a Block request body.</summary>
        /// <param name="writer">The request body encoder.</param>
        /// <param name="infoHash">The lowercase infohash.</param>
        /// <param name="index">The block index.</param>
        /// <exception cref="ArgumentException">The infohash is invalid.</exception>
        public static void WriteRequest(Wire writer, string infoHash, int index)
        {
            writer.PutDigest(infoHash);
            writer.PutLong(index);
        }

        /// <summary>Reads a complete Block request body.</summary>
        /// <param name="reader">The request body decoder.</param>
        /// <returns>The infohash and an index that some manifest can describe.</returns>
        /// <exception cref="InvalidDataException">The body is malformed or the index is outside the protocol limits.</exception>
        public static BlockRequest ReadRequest(Wire reader)
        {
            var infoHash = reader.Digest();
            var index = reader.Long();
            reader.End();
            if (index < 0 || index >= DHTManifest.MaxBlocks)
            {
                throw new InvalidDataException("Invalid requested block index.");
            }
            return new BlockRequest(infoHash, (int)index);
        }

        /// <summary>Writes a successful Block result: the raw block and its authentication path.</summary>
        /// <param name="writer">The result encoder.</param>
        /// <param name="block">The raw block, which the server has already reauthenticated against its tree.</param>
        /// <param name="tree">The Merkle tree of the content, which must have learned the block.</param>
        /// <param name="index">The block index.</param>
        public static void WriteResponse(Wire writer, ReadOnlySpan<byte> block, MerkleTree tree, int index)
        {
            writer.Put(block);
            tree.WriteProof(writer, index);
        }

        /// <summary>Reads a complete Block result and authenticates the block against the requester's manifest.</summary>
        /// <param name="reader">The result decoder.</param>
        /// <param name="manifest">The requester's own manifest; server-supplied metadata is never trusted.</param>
        /// <param name="index">The requested block index.</param>
        /// <returns>The verified raw block and its proof, borrowing the result memory.</returns>
        /// <exception cref="InvalidDataException">The block length, position, proof or content does not match the manifest.</exception>
        public static BlockResponse ReadResponse(Wire reader, DHTManifest manifest, int index)
        {
            var block = reader.Bytes(manifest.BlockSize);
            var proof = reader.Bytes(MaxProofDepth * Crypto.DigestLength);
            reader.End();
            MerkleTree.Verify(manifest, index, block.Span, proof.Span);
            return new BlockResponse(block, proof);
        }
    }
}
