using System.Diagnostics;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Content this node serves: its manifest and the Merkle tree that authenticates its blocks.</summary>
    internal sealed class LocalContent
    {
        /// <summary>Gets the manifest.</summary>
        internal DHTManifest Manifest { get; }
        /// <summary>Gets the authentication tree.</summary>
        internal MerkleTree Tree { get; }
        /// <summary>
        /// Gets or sets the <see cref="Stopwatch"/> timestamp at which a remote node last accepted an announcement of the
        /// content, or null if none did yet; guarded by the state lock.
        /// </summary>
        internal long? AnnouncedAt { get; set; }

        /// <summary>Associates a manifest with its tree.</summary>
        /// <param name="manifest">The manifest.</param>
        /// <param name="tree">The complete tree, whose root the manifest names.</param>
        internal LocalContent(DHTManifest manifest, MerkleTree tree)
        {
            Manifest = manifest;
            Tree = tree;
        }
    }
}
