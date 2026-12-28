using System;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Transport
{
    /// <summary>Waits for transport work without leaving its faults unobserved.</summary>
    internal static class TaskObserver
    {
        /// <summary>Waits for cooperative work while observing faults even if cancellation wins.</summary>
        /// <typeparam name="T">The operation result.</typeparam>
        /// <param name="task">The operation whose exceptions must remain observed.</param>
        /// <param name="cancellationToken">Cancels the wait without waiting for an uncooperative handler.</param>
        /// <returns>The completed result.</returns>
        /// <exception cref="OperationCanceledException">Cancellation wins the race.</exception>
        internal static async Task<T> AwaitCancellableAsync<T>(Task<T> task, CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                ObserveFault(task);
                cancellationToken.ThrowIfCancellationRequested();
            }
            if (task.IsCompleted)
            {
                return await task.ConfigureAwait(false);
            }
            var cancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var registration = cancellationToken.Register(() => cancelled.TrySetResult(true));
            if (await Task.WhenAny(task, cancelled.Task).ConfigureAwait(false) != task)
            {
                ObserveFault(task);
                cancellationToken.ThrowIfCancellationRequested();
            }
            return await task.ConfigureAwait(false);
        }

        /// <summary>Observes eventual errors when cancellation detaches an operation from its caller.</summary>
        /// <param name="task">The operation that may outlive its cancelled wait.</param>
        internal static void ObserveFault(Task task)
        {
            _ = task.ContinueWith(completed =>
            {
                var ignored = completed.Exception;
            }, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
    }
}
