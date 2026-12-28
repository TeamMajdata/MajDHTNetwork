using System;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork
{
    public sealed partial class MajDHTNode
    {
        /// <summary>
        /// Withdraws a key in this node's publisher namespace: signs a withdrawal whose revision supersedes every known
        /// revision and replicates it near the key and near the withdrawn file hash. Honest nodes that receive it resolve the
        /// key as withdrawn, drop provider claims and local content that no other publication references, and refuse older
        /// revisions afterwards. Copies already downloaded by others cannot be recalled, and the same content can still be
        /// published under other keys.
        /// </summary>
        /// <param name="name">The case-sensitive name in this identity's key namespace.</param>
        /// <param name="revision">
        /// The withdrawal revision, or zero to use one above every revision known locally and found in the DHT; an explicit
        /// revision must exceed both.
        /// </param>
        /// <param name="cancellationToken">Cancels discovery and replication.</param>
        /// <returns>The signed withdrawal; it remains locally effective even if no remote replica accepts it.</returns>
        /// <exception cref="ArgumentException">The name is invalid, or the explicit revision does not supersede a known revision.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="OperationCanceledException">The withdrawal was cancelled.</exception>
        public Task<DHTRecord> UnpublishAsync(string name, long revision = 0, CancellationToken cancellationToken = default)
        {
            return _publisher.UnpublishAsync(name, revision, cancellationToken);
        }

        /// <summary>
        /// Stops serving a file locally: forgets its block geometry and this node's provider claims, so block requests are
        /// refused and maintenance no longer announces it. Remote provider indexes keep this node's earlier claims until
        /// they expire, and downloaders fail over to other providers. Stored blocks remain in the caller-owned store.
        /// </summary>
        /// <param name="fileHash">The SHA-256 digest of the complete file.</param>
        /// <returns>Whether this node was providing the file.</returns>
        /// <exception cref="ArgumentException">The hash is invalid.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        public bool StopProviding(string fileHash)
        {
            return _publisher.StopProviding(fileHash);
        }
    }
}
