using System.IO;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// What an interrupted download has to remember besides its destination: the manifest, the blocks it wrote and the Merkle
    /// paths that authenticate them.
    /// </summary>
    internal sealed class DownloadState
    {
        /// <summary>The number of bytes of a digest.</summary>
        private const int DigestLength = 32;

        /// <summary>Gets the manifest.</summary>
        internal DHTManifest Manifest { get; }
        /// <summary>Gets the blocks the download wrote to its destination.</summary>
        internal Bitfield Written { get; }
        /// <summary>Gets a tree that can verify and prove the written blocks.</summary>
        internal MerkleTree Tree { get; }

        /// <summary>Combines the decoded parts.</summary>
        /// <param name="manifest">The manifest.</param>
        /// <param name="written">The written blocks.</param>
        /// <param name="tree">The tree that knows the written blocks.</param>
        private DownloadState(DHTManifest manifest, Bitfield written, MerkleTree tree)
        {
            Manifest = manifest;
            Written = written;
            Tree = tree;
        }

        /// <summary>Encodes the state of a download.</summary>
        /// <param name="manifest">The manifest.</param>
        /// <param name="written">The written blocks.</param>
        /// <param name="tree">A tree that has learned the written blocks.</param>
        /// <returns>The owned encoding.</returns>
        internal static byte[] Encode(DHTManifest manifest, Bitfield written, MerkleTree tree)
        {
            using var writer = new Wire();
            writer.Put(ProtocolTags.DownloadState);
            writer.Put(manifest.ToBytes());
            writer.Put(written.Bytes);
            tree.WritePaths(writer, written);
            return writer.ToArray();
        }

        /// <summary>Decodes a state and authenticates all of it against the infohash.</summary>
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
            var paths = reader.Bytes(((manifest.BlockCount * 2) + DigestLength) * DigestLength);
            reader.End();
            return new DownloadState(manifest, written, MerkleTree.Restore(manifest, written, paths.Span));
        }
    }
}
