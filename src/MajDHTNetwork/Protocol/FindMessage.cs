using System.Collections.Generic;
using System.IO;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>
    /// Encodes the Find operation: the request is a mode byte and a target digest; the result is the list of nodes nearest to
    /// the target and the list of peers that serve the target, each peer with the endpoints the responder observed.
    /// </summary>
    public static class FindMessage
    {
        /// <summary>Writes a Find request body.</summary>
        /// <param name="writer">The request body encoder.</param>
        /// <param name="mode">The lookup mode.</param>
        /// <param name="target">The lowercase target identifier.</param>
        /// <exception cref="System.ArgumentException">The target is invalid.</exception>
        public static void WriteRequest(Wire writer, FindMode mode, string target)
        {
            writer.PutByte((byte)mode);
            writer.PutDigest(target);
        }

        /// <summary>Reads a complete Find request body.</summary>
        /// <param name="reader">The request body decoder.</param>
        /// <returns>The lookup mode and target.</returns>
        /// <exception cref="InvalidDataException">The mode is unknown or the body is malformed.</exception>
        public static FindRequest ReadRequest(Wire reader)
        {
            var mode = reader.Byte();
            var target = reader.Digest();
            reader.End();
            if (mode > (byte)FindMode.Peers)
            {
                throw new InvalidDataException("Invalid lookup mode.");
            }
            return new FindRequest((FindMode)mode, target);
        }

        /// <summary>Writes a successful Find result.</summary>
        /// <param name="writer">The result encoder.</param>
        /// <param name="nodes">The nodes nearest to the target, bounded by the list budget.</param>
        /// <param name="peers">The swarm peers, bounded by the list budget; empty for <see cref="FindMode.Nodes"/>.</param>
        /// <param name="budget">The byte budget of each list.</param>
        public static void WriteResponse(Wire writer, IReadOnlyList<DHTPeer> nodes, IReadOnlyList<DHTPeer> peers, int budget = PeerList.DefaultBudget)
        {
            PeerList.Write(writer, nodes, budget);
            PeerList.Write(writer, peers, budget);
        }

        /// <summary>Reads and verifies a complete Find result.</summary>
        /// <param name="reader">The result decoder.</param>
        /// <returns>The verified nearest nodes and swarm peers.</returns>
        /// <exception cref="InvalidDataException">A peer is malformed, expired or forged, or the result has trailing data.</exception>
        public static FindResponse ReadResponse(Wire reader)
        {
            var nodes = PeerList.Read(reader);
            var peers = PeerList.Read(reader);
            reader.End();
            return new FindResponse(nodes, peers);
        }
    }
}
