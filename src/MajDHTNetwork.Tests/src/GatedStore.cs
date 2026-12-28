#nullable enable

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace MajDHTNetwork.Tests
{
    /// <summary>A memory store in which a test can delay the reads of chosen blocks or lose them, and which records all reads.</summary>
    internal sealed class GatedStore : IDHTContentStore
    {
        /// <summary>Holds the blocks.</summary>
        private readonly MemoryDHTContentStore _inner = new MemoryDHTContentStore();
        /// <summary>Protects the sets.</summary>
        private readonly object _gate = new object();
        /// <summary>The blocks whose reads wait for <see cref="Release"/>.</summary>
        private readonly HashSet<string> _held = new HashSet<string>(StringComparer.Ordinal);
        /// <summary>The blocks that reads no longer find.</summary>
        private readonly HashSet<string> _lost = new HashSet<string>(StringComparer.Ordinal);
        /// <summary>The blocks read since the last <see cref="TakeReads"/>.</summary>
        private readonly HashSet<string> _reads = new HashSet<string>(StringComparer.Ordinal);
        /// <summary>Completed once held reads may proceed.</summary>
        private readonly TaskCompletionSource<bool> _released = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Makes reads of a block wait for <see cref="Release"/>.</summary>
        /// <param name="blockHash">The leaf identifier.</param>
        internal void Hold(string blockHash)
        {
            lock (_gate)
            {
                _held.Add(blockHash);
            }
        }

        /// <summary>Makes reads no longer find a block until it is stored again.</summary>
        /// <param name="blockHash">The leaf identifier.</param>
        internal void Lose(string blockHash)
        {
            lock (_gate)
            {
                _lost.Add(blockHash);
            }
        }

        /// <summary>Takes the record of the blocks that were read and starts a new one.</summary>
        /// <returns>The leaf identifiers read since the last call.</returns>
        internal HashSet<string> TakeReads()
        {
            lock (_gate)
            {
                var result = new HashSet<string>(_reads, StringComparer.Ordinal);
                _reads.Clear();
                return result;
            }
        }

        /// <summary>Lets every waiting and future read proceed.</summary>
        internal void Release()
        {
            _released.TrySetResult(true);
        }

        /// <inheritdoc />
        public ValueTask PutAsync(string blockHash, ReadOnlyMemory<byte> content, CancellationToken cancellationToken)
        {
            lock (_gate)
            {
                _lost.Remove(blockHash);
            }
            return _inner.PutAsync(blockHash, content, cancellationToken);
        }

        /// <inheritdoc />
        public async ValueTask<ReadOnlyMemory<byte>?> GetAsync(string blockHash, CancellationToken cancellationToken)
        {
            bool isHeld;
            bool isLost;
            lock (_gate)
            {
                _reads.Add(blockHash);
                isHeld = _held.Contains(blockHash);
                isLost = _lost.Contains(blockHash);
            }
            if (isLost)
            {
                return null;
            }
            if (isHeld)
            {
                await _released.Task.WaitAsync(cancellationToken);
            }
            return await _inner.GetAsync(blockHash, cancellationToken);
        }
    }
}
