using Microsoft.Extensions.Logging;
using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Transport
{
    /// <summary>Retains the running work of one transport so that shutdown can drain it.</summary>
    internal sealed class TaskTracker
    {
        /// <summary>The isolated diagnostic sink.</summary>
        private readonly ILogger _logger;
        /// <summary>The live handlers, exchanges and session loops.</summary>
        private readonly ConcurrentDictionary<long, Task> _requests = new ConcurrentDictionary<long, Task>();
        /// <summary>The sequence that keys tracked work.</summary>
        private long _sequence;

        /// <summary>Creates a tracker without work.</summary>
        /// <param name="logger">The diagnostic sink for unexpected faults.</param>
        internal TaskTracker(ILogger logger)
        {
            _logger = logger;
        }

        /// <summary>Tracks work and observes faults without retaining completed tasks.</summary>
        /// <param name="request">The self-contained task.</param>
        /// <param name="reportFailure">Whether an unexpected fault should be logged as an error.</param>
        internal void Track(Task request, bool reportFailure = true)
        {
            var id = Interlocked.Increment(ref _sequence);
            _requests[id] = request;
            _ = request.ContinueWith(completed =>
            {
                _requests.TryRemove(id, out var ignored);
                if (completed.IsFaulted)
                {
                    var error = completed.Exception!.GetBaseException();
                    if (reportFailure)
                    {
                        DHTLog.Write(_logger, LogLevel.Error, "Transport task failed: ", error);
                    }
                }
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }

        /// <summary>Waits until no tracked work is left, including work added while waiting.</summary>
        /// <returns>Completion after all tracked work ended.</returns>
        internal async Task DrainAsync()
        {
            while (!_requests.IsEmpty)
            {
                try
                {
                    await Task.WhenAll(_requests.Values).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    // Each tracked fault is observed by Track; cancellation is expected during shutdown.
                }
            }
        }
    }
}
