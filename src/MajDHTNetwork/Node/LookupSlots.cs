using System;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Bounds the exchanges all lookups of a node keep in flight, so that silent nodes met by lookups cannot use up the
    /// outgoing exchanges that transfers and other requests need.
    /// </summary>
    internal sealed class LookupSlots
    {
        /// <summary>The free slots; waiting for one is not limited in time because every holder is.</summary>
        private readonly SemaphoreSlim _free;

        /// <summary>Gets how long a lookup waits for an answer before it goes on without the asked node or tries another route.</summary>
        internal TimeSpan SilenceLimit { get; }

        /// <summary>Reserves half of the node's outgoing exchanges for lookups.</summary>
        /// <param name="options">The validated options snapshot.</param>
        internal LookupSlots(DHTNodeOptions options)
        {
            _free = new SemaphoreSlim(Math.Max(1, options.MaxConcurrentRequests / 2));
            var half = TimeSpan.FromTicks(options.RequestTimeout.Ticks / 2);
            var limit = TimeSpan.FromSeconds(1);
            SilenceLimit = half < limit ? half : limit;
        }

        /// <summary>Waits for a slot.</summary>
        /// <param name="cancellationToken">Cancels waiting.</param>
        /// <returns>Completion once a slot is held, which the caller releases.</returns>
        /// <exception cref="OperationCanceledException">Waiting was cancelled.</exception>
        internal Task AcquireAsync(CancellationToken cancellationToken)
        {
            return _free.WaitAsync(cancellationToken);
        }

        /// <summary>Takes a slot only when one is free.</summary>
        /// <returns>Whether a slot is held, which the caller then releases.</returns>
        internal bool TryAcquire()
        {
            return _free.Wait(0);
        }

        /// <summary>Returns a held slot.</summary>
        internal void Release()
        {
            _free.Release();
        }
    }
}
