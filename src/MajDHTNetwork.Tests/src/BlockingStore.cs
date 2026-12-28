#nullable enable

using System;
using System.Threading;
using System.Threading.Tasks;

namespace MajDHTNetwork.Tests
{
    /// <summary>A cancellation-aware storage double that blocks server reads.</summary>
    internal sealed class BlockingStore : IDHTContentStore
    {
        /// <summary>Signals when a serving request reaches storage.</summary>
        internal TaskCompletionSource<bool> Entered { get; } = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <inheritdoc />
        public ValueTask PutAsync(string blockHash, ReadOnlyMemory<byte> content, CancellationToken cancellationToken)
        {
            return default;
        }

        /// <inheritdoc />
        public async ValueTask<ReadOnlyMemory<byte>?> GetAsync(string blockHash, CancellationToken cancellationToken)
        {
            Entered.TrySetResult(true);
            await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            return null;
        }
    }
}
