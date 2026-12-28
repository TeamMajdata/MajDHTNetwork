using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Writes the blocks of one content into a caller-owned stream in whatever order they arrive and remembers which ones the
    /// stream has.
    /// </summary>
    internal sealed class BlockDestination
    {
        /// <summary>The caller-owned stream.</summary>
        private readonly Stream _stream;
        /// <summary>The position at which the content starts.</summary>
        private readonly long _origin;
        /// <summary>Serializes the use of the stream and its position.</summary>
        private readonly SemaphoreSlim _access = new SemaphoreSlim(1, 1);
        /// <summary>The blocks the stream has, which also serves as their lock.</summary>
        private readonly Bitfield _written;

        /// <summary>Gets the manifest.</summary>
        internal DHTManifest Manifest { get; }
        /// <summary>Gets the number of blocks the stream has.</summary>
        internal int WrittenCount
        {
            get
            {
                lock (_written)
                {
                    return _written.HeldCount;
                }
            }
        }

        /// <summary>Places content at the current position of a stream.</summary>
        /// <param name="stream">The caller-owned stream, which <see cref="Check"/> accepted.</param>
        /// <param name="manifest">The manifest.</param>
        internal BlockDestination(Stream stream, DHTManifest manifest)
        {
            _stream = stream;
            _origin = stream.Position;
            _written = new Bitfield(manifest.BlockCount);
            Manifest = manifest;
        }

        /// <summary>Rejects a stream that cannot take blocks in arbitrary order or return the blocks of an earlier download.</summary>
        /// <param name="stream">The stream.</param>
        /// <param name="isResumed">Whether the stream has blocks of an earlier download.</param>
        /// <exception cref="ArgumentException">The stream is absent, not writable, not seekable or, when resumed, not readable.</exception>
        internal static void Check(Stream stream, bool isResumed)
        {
            if (stream == null || !stream.CanWrite || !stream.CanSeek)
            {
                throw new ArgumentException("A writable and seekable destination is required.", nameof(stream));
            }
            if (isResumed && !stream.CanRead)
            {
                throw new ArgumentException("Resuming requires a readable destination.", nameof(stream));
            }
        }

        /// <summary>Copies the set of blocks the stream has.</summary>
        /// <returns>An independent copy.</returns>
        internal Bitfield CopyWritten()
        {
            lock (_written)
            {
                return _written.Clone();
            }
        }

        /// <summary>Writes one block to its place.</summary>
        /// <param name="index">The block index.</param>
        /// <param name="block">The verified block.</param>
        /// <param name="cancellationToken">Cancels writing.</param>
        /// <returns>Completion after the stream took the block.</returns>
        /// <exception cref="IOException">The stream failed.</exception>
        /// <exception cref="OperationCanceledException">Writing was cancelled.</exception>
        internal async Task WriteAsync(int index, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
        {
            await _access.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                _stream.Position = PositionOf(index);
                await _stream.WriteAsync(block, cancellationToken).ConfigureAwait(false);
                MarkWritten(index);
            }
            finally
            {
                _access.Release();
            }
        }

        /// <summary>Reads back a block that an earlier download wrote and accepts it if it is still intact.</summary>
        /// <param name="index">The block index.</param>
        /// <param name="tree">A tree that knows the block.</param>
        /// <param name="buffer">Receives the block and must have its exact length.</param>
        /// <param name="cancellationToken">Cancels reading.</param>
        /// <returns>Whether the block is intact; false if the stream is too short or contains something else there.</returns>
        /// <exception cref="IOException">The stream failed.</exception>
        /// <exception cref="OperationCanceledException">Reading was cancelled.</exception>
        internal async Task<bool> TryRestoreAsync(int index, MerkleTree tree, Memory<byte> buffer, CancellationToken cancellationToken)
        {
            await _access.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                _stream.Position = PositionOf(index);
                var length = 0;
                while (length < buffer.Length)
                {
                    var count = await _stream.ReadAsync(buffer.Slice(length), cancellationToken).ConfigureAwait(false);
                    if (count == 0)
                    {
                        return false;
                    }
                    length += count;
                }
            }
            finally
            {
                _access.Release();
            }
            try
            {
                tree.VerifyLocal(Manifest, index, buffer.Span);
            }
            catch (InvalidDataException)
            {
                return false;
            }
            MarkWritten(index);
            return true;
        }

        /// <summary>Flushes the stream.</summary>
        /// <param name="cancellationToken">Cancels flushing.</param>
        /// <returns>The blocks whose bytes were flushed.</returns>
        /// <exception cref="IOException">The stream failed.</exception>
        /// <exception cref="ObjectDisposedException">The caller closed the stream.</exception>
        /// <exception cref="OperationCanceledException">Flushing was cancelled.</exception>
        internal async Task<Bitfield> FlushAsync(CancellationToken cancellationToken)
        {
            await _access.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                return CopyWritten();
            }
            finally
            {
                _access.Release();
            }
        }

        /// <summary>Leaves the stream behind the content, where writing it in order would have left it.</summary>
        /// <returns>Completion after the position was set.</returns>
        /// <exception cref="IOException">The stream failed.</exception>
        internal async Task CompleteAsync()
        {
            await _access.WaitAsync().ConfigureAwait(false);
            try
            {
                _stream.Position = _origin + Manifest.Length;
            }
            finally
            {
                _access.Release();
            }
        }

        /// <summary>Gets where a block belongs.</summary>
        /// <param name="index">The block index.</param>
        /// <returns>The position in the stream.</returns>
        private long PositionOf(int index)
        {
            return _origin + ((long)index * Manifest.BlockSize);
        }

        /// <summary>Records that the stream has a block.</summary>
        /// <param name="index">The block index.</param>
        private void MarkWritten(int index)
        {
            lock (_written)
            {
                _written.Set(index, true);
            }
        }
    }
}
