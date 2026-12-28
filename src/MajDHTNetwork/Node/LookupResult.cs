using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Keeps the validated result of one lookup or lookup round.</summary>
    internal sealed class LookupResult
    {
        /// <summary>Gets the nodes nearest the target.</summary>
        internal List<DHTPeer> Nodes { get; }
        /// <summary>Gets the peers of the target's swarm.</summary>
        internal List<DHTPeer> Peers { get; }

        /// <summary>Creates a lookup result snapshot.</summary>
        /// <param name="nodes">The nearest nodes.</param>
        /// <param name="peers">The swarm peers.</param>
        internal LookupResult(List<DHTPeer> nodes, List<DHTPeer> peers)
        {
            Nodes = nodes;
            Peers = peers;
        }
    }
}
