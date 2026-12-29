using System;
using System.Collections.Generic;
using System.IO;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>
    /// Encodes the Leave operation: the request is an integer count and that many infohashes, and a successful result is empty.
    /// The authenticated sender no longer serves the content, so the receiver stops naming it to other nodes.
    /// </summary>
    public static class LeaveMessage
    {
        /// <summary>The maximum number of infohashes in one request.</summary>
        public const int MaxInfoHashes = 256;

        /// <summary>Writes a Leave request body.</summary>
        /// <param name="writer">The request body encoder.</param>
        /// <param name="infoHashes">The lowercase infohashes, at least one and at most <see cref="MaxInfoHashes"/>.</param>
        /// <exception cref="ArgumentException">There are too few or too many infohashes, or one is invalid.</exception>
        public static void WriteRequest(Wire writer, IReadOnlyList<string> infoHashes)
        {
            if (infoHashes.Count < 1 || infoHashes.Count > MaxInfoHashes)
            {
                throw new ArgumentException("A Leave request names between one and 256 infohashes.", nameof(infoHashes));
            }
            writer.PutLong(infoHashes.Count);
            foreach (var infoHash in infoHashes)
            {
                writer.PutDigest(infoHash);
            }
        }

        /// <summary>Reads a complete Leave request body.</summary>
        /// <param name="reader">The request body decoder.</param>
        /// <returns>The lowercase infohashes in request order.</returns>
        /// <exception cref="InvalidDataException">The count is out of range or the body is malformed.</exception>
        public static List<string> ReadRequest(Wire reader)
        {
            var count = reader.Long();
            if (count < 1 || count > MaxInfoHashes)
            {
                throw new InvalidDataException("Invalid number of infohashes.");
            }
            var infoHashes = new List<string>((int)count);
            for (var index = 0; index < count; index++)
            {
                infoHashes.Add(reader.Digest());
            }
            reader.End();
            return infoHashes;
        }
    }
}
