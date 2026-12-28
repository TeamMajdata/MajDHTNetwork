using System;
using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The decoded result of a Find request.</summary>
    public readonly struct FindResponse
    {
        /// <summary>Gets the verified nodes nearest to the target, each at the endpoints the responder observed, owned by the caller.</summary>
        public List<DHTPeer> Nodes { get; }
        /// <summary>Gets verified peers of the target's swarm, each at the endpoints the responder observed, owned by the caller.</summary>
        public List<DHTPeer> Peers { get; }

        /// <summary>Creates a Find result.</summary>
        /// <param name="nodes">The nearest nodes.</param>
        /// <param name="peers">The swarm peers.</param>
        /// <exception cref="ArgumentNullException">A list is null.</exception>
        public FindResponse(List<DHTPeer> nodes, List<DHTPeer> peers)
        {
            Nodes = nodes ?? throw new ArgumentNullException(nameof(nodes));
            Peers = peers ?? throw new ArgumentNullException(nameof(peers));
        }
    }
}
