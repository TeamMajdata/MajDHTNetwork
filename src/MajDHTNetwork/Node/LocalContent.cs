using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Keeps the signed content geometry with its Merkle authentication tree.</summary>
    internal sealed class LocalContent
    {
        /// <summary>The content geometry, with an associated signed key.</summary>
        internal DHTRecord Record { get; }
        /// <summary>The precomputed authentication paths.</summary>
        internal MerkleTree Tree { get; }

        /// <summary>Associates a record and immutable tree.</summary>
        /// <param name="record">The signed geometry.</param>
        /// <param name="tree">The corresponding Merkle tree.</param>
        internal LocalContent(DHTRecord record, MerkleTree tree)
        {
            Record = record;
            Tree = tree;
        }
    }
}
