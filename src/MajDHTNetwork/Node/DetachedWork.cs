using System.Collections.Generic;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Retains the requests that may outlive the operation that sent them, so that shutdown can drain them. Cancelling a request
    /// closes the session it shares with others, so an operation that no longer needs an answer lets the request run out.
    /// </summary>
    internal sealed class DetachedWork
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The requests; completed ones are removed when another one is added.</summary>
        private readonly List<Task> _work = new List<Task>();

        /// <summary>Creates an empty collection.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        internal DetachedWork(NodeContext context)
        {
            _context = context;
        }

        /// <summary>Retains a request until it completes.</summary>
        /// <param name="work">The request, which ends with the node lifetime at the latest and never faults.</param>
        internal void Track(Task work)
        {
            if (work.IsCompleted)
            {
                return;
            }
            lock (_context.Gate)
            {
                _work.RemoveAll(entry => entry.IsCompleted);
                _work.Add(work);
            }
        }

        /// <summary>Lists the requests for shutdown draining.</summary>
        /// <returns>A snapshot of the retained tasks.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal List<Task> WorkLocked()
        {
            return new List<Task>(_work);
        }
    }
}
