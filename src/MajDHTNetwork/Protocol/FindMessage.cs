using System;
using System.Collections.Generic;
using System.IO;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>
    /// Encodes the Find operation: the request is a mode byte and a target string; the result is a record or empty bytes,
    /// the peer list nearest to the target and the provider peer list, each peer with the endpoints the responder observed.
    /// </summary>
    public static class FindMessage
    {
        /// <summary>The maximum UTF-8 length of a lookup target.</summary>
        public const int MaxTargetLength = 1024;

        /// <summary>Writes a Find request body.</summary>
        /// <param name="writer">The request body encoder.</param>
        /// <param name="mode">The lookup mode.</param>
        /// <param name="target">The lookup target.</param>
        public static void WriteRequest(Wire writer, FindMode mode, string target)
        {
            writer.PutByte((byte)mode);
            writer.PutText(target);
        }

        /// <summary>Reads a complete Find request body.</summary>
        /// <param name="reader">The request body decoder.</param>
        /// <returns>The lookup mode and target; the receiver interprets the target according to the mode.</returns>
        /// <exception cref="InvalidDataException">The mode is unknown, the target is oversized or the body has trailing data.</exception>
        public static FindRequest ReadRequest(Wire reader)
        {
            var mode = reader.Byte();
            var target = reader.Text(MaxTargetLength);
            reader.End();
            if (mode > (byte)FindMode.Providers)
            {
                throw new InvalidDataException("Invalid lookup mode.");
            }
            return new FindRequest((FindMode)mode, target);
        }

        /// <summary>Writes a successful Find result.</summary>
        /// <param name="writer">The result encoder.</param>
        /// <param name="record">The record matching a <see cref="FindMode.Record"/> target, or null to write empty bytes.</param>
        /// <param name="peers">The peers nearest to the target, bounded by the list budget.</param>
        /// <param name="providers">The providers, bounded by the list budget.</param>
        /// <param name="budget">The byte budget of each peer list.</param>
        public static void WriteResponse(Wire writer, DHTRecord? record, IReadOnlyList<DHTPeer> peers, IReadOnlyList<DHTPeer> providers,
            int budget = PeerList.DefaultBudget)
        {
            if (record == null)
            {
                writer.Put(ReadOnlySpan<byte>.Empty);
            }
            else
            {
                writer.Put(record.Encoded);
            }
            PeerList.Write(writer, peers, budget);
            PeerList.Write(writer, providers, budget);
        }

        /// <summary>Reads and verifies a complete Find result.</summary>
        /// <param name="reader">The result decoder.</param>
        /// <returns>The verified record, nearest peers and providers; the caller still checks that the record belongs to its target.</returns>
        /// <exception cref="InvalidDataException">A record or peer is malformed, expired or forged, or the result has trailing data.</exception>
        public static FindResponse ReadResponse(Wire reader)
        {
            var encoded = reader.Bytes(DHTRecord.MaxEncodedLength);
            var record = encoded.Length == 0 ? null : DHTRecord.ParseCached(encoded);
            var peers = PeerList.Read(reader);
            var providers = PeerList.Read(reader);
            reader.End();
            return new FindResponse(record, peers, providers);
        }
    }
}
