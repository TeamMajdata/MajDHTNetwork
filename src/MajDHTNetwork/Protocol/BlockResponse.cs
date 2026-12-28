using System;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>A block that was authenticated against the requester's manifest, with the proof that authenticated it.</summary>
    public readonly struct BlockResponse
    {
        /// <summary>Gets the raw block, borrowing the result memory.</summary>
        public ReadOnlyMemory<byte> Block { get; }
        /// <summary>Gets the packed sibling digests, borrowing the result memory.</summary>
        public ReadOnlyMemory<byte> Proof { get; }

        /// <summary>Associates a verified block with its proof.</summary>
        /// <param name="block">The raw block.</param>
        /// <param name="proof">The packed sibling digests.</param>
        internal BlockResponse(ReadOnlyMemory<byte> block, ReadOnlyMemory<byte> proof)
        {
            Block = block;
            Proof = proof;
        }
    }
}
