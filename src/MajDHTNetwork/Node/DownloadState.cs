using System;
using System.Collections.Generic;
using System.IO;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// What an interrupted download has to remember besides its destination: the manifest, the blocks it wrote, the Merkle paths
    /// that authenticate them and where peers answered it. The infohash authenticates everything but the endpoints, whose
    /// digest reveals accidental damage only.
    /// </summary>
    internal sealed class DownloadState
    {
        /// <summary>The maximum number of bytes of the encoded endpoints, whose longest addresses have a scope.</summary>
        private const int MaxEndpointsLength = 4096;

        /// <summary>Gets the manifest.</summary>
        internal DHTManifest Manifest { get; }
        /// <summary>Gets the blocks the download wrote to its destination.</summary>
        internal Bitfield Written { get; }
        /// <summary>Gets a tree that can verify and prove the written blocks.</summary>
        internal MerkleTree Tree { get; }
        /// <summary>Gets the endpoints of the peers that answered the download, the latest answer first.</summary>
        internal IReadOnlyList<DHTEndpoint> Endpoints { get; }

        /// <summary>Combines the decoded parts.</summary>
        /// <param name="manifest">The manifest.</param>
        /// <param name="written">The written blocks.</param>
        /// <param name="tree">The tree that knows the written blocks.</param>
        /// <param name="endpoints">The endpoints of the peers that answered.</param>
        private DownloadState(DHTManifest manifest, Bitfield written, MerkleTree tree, IReadOnlyList<DHTEndpoint> endpoints)
        {
            Endpoints = endpoints;
            Manifest = manifest;
            Written = written;
            Tree = tree;
        }

        /// <summary>Encodes the state of a download.</summary>
        /// <param name="manifest">The manifest.</param>
        /// <param name="written">The written blocks.</param>
        /// <param name="tree">A tree that has learned the written blocks.</param>
        /// <param name="endpoints">
        /// At most <see cref="AnsweredPeers.MaxEndpoints"/> endpoints of peers that answered, the latest answer first.
        /// </param>
        /// <returns>The owned encoding.</returns>
        internal static byte[] Encode(DHTManifest manifest, Bitfield written, MerkleTree tree, IReadOnlyList<DHTEndpoint> endpoints)
        {
            using var writer = new Wire();
            writer.Put(ProtocolTags.DownloadState);
            writer.Put(manifest.ToBytes());
            writer.Put(written.Bytes);
            tree.WritePaths(writer, written);
            using var section = new Wire();
            section.PutLong(endpoints.Count);
            foreach (var endpoint in endpoints)
            {
                endpoint.Write(section);
            }
            writer.Put(section.WrittenSpan);
            writer.Put(Crypto.Hash(section.WrittenSpan));
            return writer.ToArray();
        }

        /// <summary>Decodes a state and authenticates all of it but the endpoints against the infohash.</summary>
        /// <param name="encoded">The encoded state.</param>
        /// <param name="infoHash">The trusted infohash.</param>
        /// <returns>The state, which shares no memory with the encoding.</returns>
        /// <exception cref="InvalidDataException">The state is damaged or belongs to other content.</exception>
        internal static DownloadState Parse(byte[] encoded, string infoHash)
        {
            using var reader = new Wire(encoded);
            if (!reader.Tag(ProtocolTags.DownloadState))
            {
                throw new InvalidDataException("Unsupported download state version.");
            }
            var manifest = DHTManifest.Parse(reader.Bytes(DHTManifest.MaxEncodedLength).Span);
            if (manifest.InfoHash != infoHash)
            {
                throw new InvalidDataException("The download state belongs to other content.");
            }
            var written = Bitfield.Parse(reader.Bytes((manifest.BlockCount + 7) / 8).Span, manifest.BlockCount);
            // No state needs more digests than the whole tree has nodes, which is less than twice the leaves and one per level.
            var paths = reader.Bytes(((manifest.BlockCount * 2) + Crypto.DigestLength) * Crypto.DigestLength);
            var section = reader.Bytes(MaxEndpointsLength);
            var digest = reader.Bytes(Crypto.DigestLength);
            reader.End();
            if (!digest.Span.SequenceEqual(Crypto.Hash(section.Span)))
            {
                throw new InvalidDataException("The endpoints in the download state are damaged.");
            }
            return new DownloadState(manifest, written, MerkleTree.Restore(manifest, written, paths.Span), ReadEndpoints(section));
        }

        /// <summary>Decodes the endpoints of the peers that answered.</summary>
        /// <param name="section">The encoded endpoints.</param>
        /// <returns>The endpoints, the latest answer first.</returns>
        /// <exception cref="InvalidDataException">There are too many endpoints or one is malformed.</exception>
        private static List<DHTEndpoint> ReadEndpoints(ReadOnlyMemory<byte> section)
        {
            using var reader = new Wire(section);
            var count = reader.Long();
            if (count < 0 || count > AnsweredPeers.MaxEndpoints)
            {
                throw new InvalidDataException("Invalid number of endpoints in the download state.");
            }
            var endpoints = new List<DHTEndpoint>((int)count);
            for (var index = 0; index < count; index++)
            {
                endpoints.Add(DHTEndpoint.Read(reader));
            }
            reader.End();
            return endpoints;
        }
    }
}
