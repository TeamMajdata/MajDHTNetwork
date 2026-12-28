using System.IO;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>
    /// Encodes the Have operation: the request is an infohash; the result is the manifest and the bitfield of the blocks the
    /// responder can serve now. A node that serves none of the content rejects the request.
    /// </summary>
    public static class HaveMessage
    {
        /// <summary>Writes a Have request body.</summary>
        /// <param name="writer">The request body encoder.</param>
        /// <param name="infoHash">The lowercase infohash.</param>
        /// <exception cref="System.ArgumentException">The infohash is invalid.</exception>
        public static void WriteRequest(Wire writer, string infoHash)
        {
            writer.PutDigest(infoHash);
        }

        /// <summary>Reads a complete Have request body.</summary>
        /// <param name="reader">The request body decoder.</param>
        /// <returns>The lowercase infohash.</returns>
        /// <exception cref="InvalidDataException">The body is malformed.</exception>
        public static string ReadRequest(Wire reader)
        {
            var infoHash = reader.Digest();
            reader.End();
            return infoHash;
        }

        /// <summary>Writes a successful Have result.</summary>
        /// <param name="writer">The result encoder.</param>
        /// <param name="manifest">The manifest of the content.</param>
        /// <param name="blocks">The blocks the responder can serve.</param>
        public static void WriteResponse(Wire writer, DHTManifest manifest, Bitfield blocks)
        {
            writer.Put(manifest.Encoded);
            writer.Put(blocks.Bytes);
        }

        /// <summary>Reads a complete Have result and checks the manifest against the requested infohash.</summary>
        /// <param name="reader">The result decoder.</param>
        /// <param name="infoHash">The requested infohash.</param>
        /// <returns>The authenticated manifest and the claimed blocks, both owned by the caller.</returns>
        /// <exception cref="InvalidDataException">
        /// The result is malformed, the manifest has another infohash, or the bitfield does not match its block count.
        /// </exception>
        public static HaveResponse ReadResponse(Wire reader, string infoHash)
        {
            var manifest = DHTManifest.Parse(reader.Bytes(DHTManifest.MaxEncodedLength).Span);
            var bits = reader.Bytes((DHTManifest.MaxBlocks + 7) / 8);
            reader.End();
            if (manifest.InfoHash != infoHash)
            {
                throw new InvalidDataException("The manifest differs from the requested infohash.");
            }
            return new HaveResponse(manifest, Bitfield.Parse(bits.Span, manifest.BlockCount));
        }
    }
}
