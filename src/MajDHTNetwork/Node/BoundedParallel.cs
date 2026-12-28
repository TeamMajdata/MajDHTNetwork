using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Runs asynchronous operations over a list with a bound on the operations in flight.</summary>
    internal static class BoundedParallel
    {
        /// <summary>Applies an asynchronous operation to every item in order, keeping at most a given number in flight.</summary>
        /// <typeparam name="T">The item type.</typeparam>
        /// <param name="items">The items.</param>
        /// <param name="parallelism">The maximum operations in flight, at least one.</param>
        /// <param name="operation">The operation applied to one item; it must handle the failures it wants to tolerate.</param>
        /// <returns>Completion after every operation ended; an escaping failure propagates once the other workers ended.</returns>
        internal static async Task ForEachAsync<T>(IReadOnlyList<T> items, int parallelism, Func<T, Task> operation)
        {
            var next = -1;
            var workers = new Task[Math.Min(Math.Max(1, parallelism), items.Count)];
            for (var index = 0; index < workers.Length; index++)
            {
                workers[index] = RunAsync();
            }
            await Task.WhenAll(workers).ConfigureAwait(false);

            async Task RunAsync()
            {
                while (true)
                {
                    var index = Interlocked.Increment(ref next);
                    if (index >= items.Count)
                    {
                        return;
                    }
                    await operation(items[index]).ConfigureAwait(false);
                }
            }
        }
    }
}
