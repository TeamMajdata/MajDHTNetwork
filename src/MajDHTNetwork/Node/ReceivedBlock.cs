using System;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>A verified block together with its proof and the response frame both lie in, which disposing releases.</summary>
    internal readonly struct ReceivedBlock : IDisposable
    {
        /// <summary>The block inside its response frame, or a stable view of a block from the local store.</summary>
        private readonly OwnedMemory _block;

        /// <summary>Gets the raw block, valid until this value is disposed.</summary>
        internal ReadOnlyMemory<byte> Bytes => _block.Bytes;
        /// <summary>Gets the packed sibling digests, valid until this value is disposed; empty for a block from the local store.</summary>
        internal ReadOnlyMemory<byte> Proof { get; }
        /// <summary>Gets whether the block came from the local store, which therefore already holds it.</summary>
        internal bool IsStored { get; }

        /// <summary>Wraps a block that a peer returned.</summary>
        /// <param name="frame">The response frame, which this value now owns.</param>
        /// <param name="response">The verified block and proof inside the frame.</param>
        internal ReceivedBlock(OwnedMemory frame, BlockResponse response)
        {
            _block = frame.Narrow(response.Block);
            Proof = response.Proof;
            IsStored = false;
        }

        /// <summary>Wraps a verified block from the local store.</summary>
        /// <param name="stored">The stable store view.</param>
        internal ReceivedBlock(ReadOnlyMemory<byte> stored)
        {
            _block = new OwnedMemory(stored);
            Proof = ReadOnlyMemory<byte>.Empty;
            IsStored = true;
        }

        /// <summary>Gets bytes that stay valid after this value is disposed.</summary>
        /// <returns>GC-owned memory that never aliases a pooled frame.</returns>
        internal ReadOnlyMemory<byte> Preserve()
        {
            return _block.Preserve();
        }

        /// <summary>Releases the response frame, if any.</summary>
        public void Dispose()
        {
            _block.Dispose();
        }
    }
}
