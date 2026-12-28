using System;
using System.Collections.Generic;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>The search of a swarm for a manifest, whose remaining answers tell a download which blocks the peers have.</summary>
    internal sealed class ManifestSearch
    {
        /// <summary>Gets the peers of the swarm.</summary>
        internal IReadOnlyList<DHTPeer> Peers { get; }
        /// <summary>Gets the peers asked so far by node identifier, each with its answer, which never faults.</summary>
        internal Dictionary<string, Task<HaveAnswer>> Answers { get; } = new Dictionary<string, Task<HaveAnswer>>(StringComparer.Ordinal);
        /// <summary>Gets or sets the authenticated manifest, or null while no peer returned it.</summary>
        internal DHTManifest? Manifest { get; set; }

        /// <summary>Creates a search that asked nobody yet.</summary>
        /// <param name="peers">The peers of the swarm.</param>
        internal ManifestSearch(IReadOnlyList<DHTPeer> peers)
        {
            Peers = peers;
        }
    }
}
