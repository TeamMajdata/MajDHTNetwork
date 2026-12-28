using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Writes the blocks of one content into a caller-owned stream in whatever order they arrive.</summary>
    internal sealed class BlockDestination
    {
        /// <summary>The caller-owned stream.</summary>
        private readonly Stream _stream;
        /// <summary>The position at which the content starts.</summary>
        private readonly long _origin;
        /// <summary>The manifest.</summary>
        private readonly DHTManifest _manifest;
        /// <summary>Serializes the use of the stream and its position.</summary>
        private readonly SemaphoreSlim _access = new SemaphoreSlim(1, 1);

        /// <summary>Places content at the current position of a stream.</summary>
        /// <param name="stream">The caller-owned stream, which <see cref="Check"/> accepted.</param>
        /// <param name="manifest">The manifest.</param>
        internal BlockDestination(Stream stream, DHTManifest manifest)
        {
            _stream = stream;
            _origin = stream.Position;
            _manifest = manifest;
        }

        /// <summary>Rejects a stream that cannot take blocks in arbitrary order.</summary>
        /// <param name="stream">The stream.</param>
        /// <exception cref="ArgumentException">The stream is absent, not writable or not seekable.</exception>
        internal static void Check(Stream stream)
        {
            if (stream == null || !stream.CanWrite || !stream.CanSeek)
            {
                throw new ArgumentException("A writable and seekable destination is required.", nameof(stream));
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
                _stream.Position = _origin + ((long)index * _manifest.BlockSize);
                await _stream.WriteAsync(block, cancellationToken).ConfigureAwait(false);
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
                _stream.Position = _origin + _manifest.Length;
            }
            finally
            {
                _access.Release();
            }
        }
    }
}
