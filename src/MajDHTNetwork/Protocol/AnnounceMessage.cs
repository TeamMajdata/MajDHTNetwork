using System.IO;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>
    /// Encodes the Announce operation: the request is an infohash and a successful result is empty. The receiver lists the
    /// authenticated sender, at the source endpoint it observed, as a peer that serves at least part of the content.
    /// </summary>
    public static class AnnounceMessage
    {
        /// <summary>Writes an Announce request body.</summary>
        /// <param name="writer">The request body encoder.</param>
        /// <param name="infoHash">The lowercase infohash.</param>
        /// <exception cref="System.ArgumentException">The infohash is invalid.</exception>
        public static void WriteRequest(Wire writer, string infoHash)
        {
            writer.PutDigest(infoHash);
        }

        /// <summary>Reads a complete Announce request body.</summary>
        /// <param name="reader">The request body decoder.</param>
        /// <returns>The lowercase infohash.</returns>
        /// <exception cref="InvalidDataException">The body is malformed.</exception>
        public static string ReadRequest(Wire reader)
        {
            var infoHash = reader.Digest();
            reader.End();
            return infoHash;
        }
    }
}
