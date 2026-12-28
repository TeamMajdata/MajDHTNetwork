using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork
{
    public sealed partial class MajDHTNode
    {
        /// <summary>
        /// Exports the routing table: the identity and observed endpoints of every contact currently used as a lookup hop,
        /// nearest to this node first. Persist the result with the application's storage and pass it to
        /// <see cref="RestoreRoutingTableAsync"/> after a restart, so the node rejoins through the nodes it already knew
        /// instead of depending on bootstrap endpoints alone.
        /// </summary>
        /// <returns>An owned snapshot without signatures, keys or content; it may describe no contacts.</returns>
        /// <remarks>
        /// The snapshot keeps endpoints rather than signed contacts: contact leases last at most a day, so a snapshot restored
        /// later has to ask every endpoint for its current signed contact anyway. It can be taken at any time, including
        /// before the node starts and after it stopped.
        /// </remarks>
        public byte[] ExportRoutingTable()
        {
            return _snapshots.ExportRoutingTable();
        }

        /// <summary>
        /// Restores a routing table exported by <see cref="ExportRoutingTable"/>: asks the saved endpoints for their current
        /// signed contacts, admits every node that still answers under its saved identity, registers with the answering
        /// Traversal nodes and Forwarders when NAT traversal is enabled, and then discovers this node's current neighbors.
        /// Endpoints that no longer answer, or answer under another identity, are skipped.
        /// </summary>
        /// <param name="snapshot">The exported snapshot.</param>
        /// <param name="cancellationToken">Cancels the restoration.</param>
        /// <returns>The number of saved contacts that answered and were admitted; zero when none did.</returns>
        /// <remarks>
        /// At most sixteen saved contacts, and at most half of <see cref="DHTNodeOptions.MaxConcurrentRequests"/>, are
        /// contacted at once, each at its saved endpoints in order with the preferred transport first, so a snapshot full of
        /// unreachable nodes costs a few request timeouts per sixteen contacts.
        /// Whoever answers at a saved endpoint under the saved identity becomes a contact, so, like bootstrap endpoints, a
        /// snapshot must come from the application's own trusted storage. Restoring and bootstrapping combine freely.
        /// </remarks>
        /// <exception cref="InvalidDataException">The snapshot is malformed.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="OperationCanceledException">The restoration was cancelled.</exception>
        public Task<int> RestoreRoutingTableAsync(ReadOnlyMemory<byte> snapshot, CancellationToken cancellationToken = default)
        {
            return _snapshots.RestoreRoutingTableAsync(snapshot, cancellationToken);
        }
    }
}
