using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>A contact as kept in a routing snapshot: its identity and the endpoints observed for it when exported.</summary>
    internal sealed class SavedContact
    {
        /// <summary>Gets the node identifier that must answer at one of the endpoints.</summary>
        internal string NodeId { get; }
        /// <summary>Gets the observed endpoints in their saved order.</summary>
        internal IReadOnlyList<DHTEndpoint> Endpoints { get; }

        /// <summary>Creates a saved contact.</summary>
        /// <param name="nodeId">The node identifier.</param>
        /// <param name="endpoints">The observed endpoints.</param>
        internal SavedContact(string nodeId, IReadOnlyList<DHTEndpoint> endpoints)
        {
            NodeId = nodeId;
            Endpoints = endpoints;
        }
    }
}
