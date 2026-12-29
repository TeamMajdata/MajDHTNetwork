using System.Collections.Generic;
using System.IO;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>
    /// Encodes the Have operation: the request is a mode byte and an infohash; the result is the manifest, the bitfield of the
    /// blocks the responder can serve now, and a list of other peers of the swarm. A node that serves none of the content
    /// rejects the request.
    /// </summary>
    public static class HaveMessage
    {
        /// <summary>
        /// The byte budget of the peer list, which keeps a result below the envelope limit even with the largest bitfield.
        /// </summary>
        public const int PeersBudget = 20000;

        /// <summary>Writes a Have request body.</summary>
        /// <param name="writer">The request body encoder.</param>
        /// <param name="mode">What to ask for.</param>
        /// <param name="infoHash">The lowercase infohash.</param>
        /// <exception cref="System.ArgumentException">The infohash is invalid.</exception>
        public static void WriteRequest(Wire writer, HaveMode mode, string infoHash)
        {
            writer.PutByte((byte)mode);
            writer.PutDigest(infoHash);
        }

        /// <summary>Reads a complete Have request body.</summary>
        /// <param name="reader">The request body decoder.</param>
        /// <returns>The mode and the lowercase infohash.</returns>
        /// <exception cref="InvalidDataException">The mode is unknown or the body is malformed.</exception>
        public static HaveRequest ReadRequest(Wire reader)
        {
            var mode = reader.Byte();
            var infoHash = reader.Digest();
            reader.End();
            if (mode > (byte)HaveMode.BlocksAndPeers)
            {
                throw new InvalidDataException("Invalid Have mode.");
            }
            return new HaveRequest((HaveMode)mode, infoHash);
        }

        /// <summary>Writes a successful Have result.</summary>
        /// <param name="writer">The result encoder.</param>
        /// <param name="manifest">The manifest of the content.</param>
        /// <param name="blocks">The blocks the responder can serve.</param>
        /// <param name="peers">
        /// Other peers of the swarm, of which the leading ones that fit <see cref="PeersBudget"/> are written; empty for
        /// <see cref="HaveMode.Blocks"/>.
        /// </param>
        public static void WriteResponse(Wire writer, DHTManifest manifest, Bitfield blocks, IReadOnlyList<DHTPeer> peers)
        {
            writer.Put(manifest.Encoded);
            writer.Put(blocks.Bytes);
            PeerList.Write(writer, peers, PeersBudget);
        }

        /// <summary>Reads a complete Have result and checks the manifest against the requested infohash.</summary>
        /// <param name="reader">The result decoder.</param>
        /// <param name="infoHash">The requested infohash.</param>
        /// <returns>The authenticated manifest, the claimed blocks and the named peers, all owned by the caller.</returns>
        /// <exception cref="InvalidDataException">
        /// The result is malformed, the manifest has another infohash, the bitfield does not match its block count, or a peer is
        /// malformed, expired or forged.
        /// </exception>
        public static HaveResponse ReadResponse(Wire reader, string infoHash)
        {
            var manifest = DHTManifest.Parse(reader.Bytes(DHTManifest.MaxEncodedLength).Span);
            var bits = reader.Bytes((DHTManifest.MaxBlocks + 7) / 8);
            if (manifest.InfoHash != infoHash)
            {
                throw new InvalidDataException("The manifest differs from the requested infohash.");
            }
            var blocks = Bitfield.Parse(bits.Span, manifest.BlockCount);
            var peers = PeerList.Read(reader);
            reader.End();
            return new HaveResponse(manifest, blocks, peers);
        }
    }
}
