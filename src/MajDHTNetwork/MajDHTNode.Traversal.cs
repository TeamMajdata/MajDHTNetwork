using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork
{
    public sealed partial class MajDHTNode
    {
        /// <summary>Registers the node's bound TCP and UDP endpoints with a Traversal node and maintains the leases until shutdown.</summary>
        /// <param name="traversal">A Traversal node at the endpoints observed for it.</param>
        /// <param name="cancellationToken">Cancels initial registration; successful registrations subsequently follow the node lifetime.</param>
        /// <returns>Completion after at least one common transport has registered.</returns>
        /// <exception cref="ArgumentException">The peer cannot coordinate traversal or has no observed endpoint.</exception>
        /// <exception cref="InvalidOperationException">The node is not running or traversal is disabled.</exception>
        /// <exception cref="IOException">No common transport could register or the Traversal node limit was reached.</exception>
        /// <exception cref="OperationCanceledException">Registration was cancelled.</exception>
        public Task RegisterTraversalAsync(DHTPeer traversal, CancellationToken cancellationToken = default)
        {
            return _assistants.RegisterTraversalAsync(traversal, cancellationToken);
        }

        /// <summary>Asks a Traversal node to introduce two registered peers, probes simultaneously, and retains an authenticated direct route.</summary>
        /// <param name="peer">The final peer, which must also have registered with the Traversal node.</param>
        /// <param name="traversal">The common Traversal node.</param>
        /// <param name="transport">The TCP or UDP transport to punch.</param>
        /// <param name="cancellationToken">Cancels negotiation and the local probe.</param>
        /// <returns>True when a direct probe or incoming peer probe was authenticated; otherwise false when negotiation or probing timed out.</returns>
        /// <exception cref="ArgumentException">The peer, Traversal node or transport is invalid.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="OperationCanceledException">The caller or node lifetime was cancelled.</exception>
        public Task<bool> TryPunchAsync(DHTPeer peer, DHTPeer traversal, DHTTransport transport, CancellationToken cancellationToken = default)
        {
            return _punching.TryPunchAsync(peer, traversal, transport, cancellationToken);
        }

        /// <summary>
        /// Waits for every retained session loop, probe, route keepalive, reachability check and contact announcement after
        /// lifetime cancellation.
        /// </summary>
        /// <returns>Completion after all background assistance work has drained.</returns>
        private Task DrainAssistanceAsync()
        {
            lock (_context.Gate)
            {
                var work = ReachabilityWorkLocked();
                work.Add(_keepAlive.Work);
                foreach (var session in _sessions.SessionsLocked())
                {
                    work.Add(session.Work);
                }
                work.AddRange(_punches.WorkLocked());
                return Task.WhenAll(work);
            }
        }
    }
}
