using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>
    /// Chooses how a node reaches another node: which observed endpoints and transports to dial, and which Traversal nodes
    /// to punch through afterwards. Implementations must be thread-safe and must not perform network I/O.
    /// </summary>
    /// <remarks>
    /// Routes are only attempted, never trusted: every response is still authenticated against the destination's identity.
    /// Authenticated routes that the node already learned through hole punching or traversal registrations are tried before the
    /// selected direct routes. The node attempts at most sixteen direct routes and thirty-two Traversal nodes, and skips
    /// Traversal nodes that are local, the destination itself or repeated. A Traversal node the node does not know yet must
    /// first answer under its named identity.
    /// </remarks>
    public interface IDHTRouteSelector
    {
        /// <summary>Orders the direct endpoint and transport attempts for a destination.</summary>
        /// <param name="destination">The destination at the endpoints this node or a referrer observed for it.</param>
        /// <param name="context">The local node's routing state.</param>
        /// <returns>The direct attempts in order; empty to skip direct access.</returns>
        IReadOnlyList<DHTDirectRoute> SelectDirectRoutes(DHTPeer destination, DHTRouteContext context);

        /// <summary>Orders the Traversal nodes to punch through after every direct attempt failed.</summary>
        /// <param name="destination">The destination, whose contact carries its hints.</param>
        /// <param name="registeredTraversalNodes">The Traversal nodes that hold a live registration of the local node.</param>
        /// <param name="context">The local node's routing state.</param>
        /// <returns>The Traversal nodes in order; empty to fail without punching.</returns>
        IReadOnlyList<DHTTraversalNode> SelectTraversalNodes(DHTPeer destination, IReadOnlyList<DHTTraversalNode> registeredTraversalNodes,
            DHTRouteContext context);
    }
}
