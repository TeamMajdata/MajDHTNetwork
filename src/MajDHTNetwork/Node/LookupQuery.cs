using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>One query of a lookup: the asked node, its pending reply and how long it has been silent.</summary>
    internal sealed class LookupQuery
    {
        /// <summary>Protects the cancellation source against use after its disposal.</summary>
        private readonly object _gate = new object();
        /// <summary>Cancels the query when nobody waits for it any more; disposed when the query ends.</summary>
        private readonly CancellationTokenSource _cancellation;
        /// <summary>The time of sending as a stopwatch timestamp, or zero while the query waits for a slot.</summary>
        private long _sentAt;
        /// <summary>Whether the query ended.</summary>
        private bool _hasEnded;

        /// <summary>Gets the asked node.</summary>
        internal DHTPeer Peer { get; }
        /// <summary>Gets the validated reply, or null for an unusable node; set once when the query starts.</summary>
        internal Task<LookupResult?> Reply { get; private set; } = Task.FromResult<LookupResult?>(null);
        /// <summary>Gets the lifetime of the query.</summary>
        internal CancellationToken Token { get; }
        /// <summary>Gets whether the query was given up without a verdict about the node.</summary>
        internal bool IsAbandoned { get; private set; }
        /// <summary>Gets how long the node has been silent, or zero while the query still waits for a slot.</summary>
        internal TimeSpan Silence
        {
            get
            {
                var sentAt = Interlocked.Read(ref _sentAt);
                return sentAt == 0 ? TimeSpan.Zero : TimeSpan.FromSeconds((Stopwatch.GetTimestamp() - sentAt) / (double)Stopwatch.Frequency);
            }
        }

        /// <summary>Creates an unsent query.</summary>
        /// <param name="peer">The asked node.</param>
        /// <param name="lifetime">The node lifetime; a query can outlive the lookup that started it.</param>
        internal LookupQuery(DHTPeer peer, CancellationToken lifetime)
        {
            Peer = peer;
            _cancellation = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
            Token = _cancellation.Token;
        }

        /// <summary>Starts the query.</summary>
        /// <param name="ask">Asks the node; it must translate the node's failures and the query's cancellation to a null reply.</param>
        internal void Start(Func<LookupQuery, Task<LookupResult?>> ask)
        {
            Reply = RunAsync(ask);
        }

        /// <summary>Starts measuring the silence of the node.</summary>
        internal void MarkSent()
        {
            Interlocked.Exchange(ref _sentAt, Stopwatch.GetTimestamp());
        }

        /// <summary>Gives the query up without a verdict about the node.</summary>
        internal void Abandon()
        {
            lock (_gate)
            {
                if (_hasEnded)
                {
                    return;
                }
                IsAbandoned = true;
                // The timer cancels on another thread, so no continuation of the query runs inside the lock.
                _cancellation.CancelAfter(TimeSpan.Zero);
            }
        }

        /// <summary>Runs the query and releases its cancellation source.</summary>
        /// <param name="ask">Asks the node.</param>
        /// <returns>The reply.</returns>
        private async Task<LookupResult?> RunAsync(Func<LookupQuery, Task<LookupResult?>> ask)
        {
            try
            {
                return await ask(this).ConfigureAwait(false);
            }
            finally
            {
                lock (_gate)
                {
                    _hasEnded = true;
                    _cancellation.Dispose();
                }
            }
        }
    }
}
