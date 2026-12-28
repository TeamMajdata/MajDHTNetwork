using System;
using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Asks the route selector for the routes to a peer and bounds and filters its answers.</summary>
    internal sealed class RoutePlanner
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The transmission statistics of contacted peers.</summary>
        private readonly PeerStatisticsStore _statistics;
        /// <summary>The sessions this node keeps with Traversal nodes.</summary>
        private readonly AssistantSessionTable _sessions;
        /// <summary>The caller-supplied or default route selection.</summary>
        private readonly IDHTRouteSelector _routeSelector;
        /// <summary>The maximum direct routes attempted for one request.</summary>
        private const int MaxDirectRoutes = 16;
        /// <summary>The maximum Traversal nodes punched through for one request.</summary>
        private const int MaxTraversalAttempts = 32;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="sessions">The sessions this node keeps with Traversal nodes.</param>
        /// <param name="routeSelector">The caller-supplied or default route selection.</param>
        internal RoutePlanner(PeerLink link, AssistantSessionTable sessions, IDHTRouteSelector routeSelector)
        {
            _context = link.Context;
            _statistics = link.Statistics;
            _sessions = sessions;
            _routeSelector = routeSelector;
        }

        /// <summary>Asks the route selector for direct attempts and bounds the result.</summary>
        /// <param name="destination">The destination at its observed endpoints.</param>
        /// <returns>At most sixteen direct routes.</returns>
        internal List<DHTDirectRoute> SelectDirectRoutes(DHTPeer destination)
        {
            var result = new List<DHTDirectRoute>();
            foreach (var route in _routeSelector.SelectDirectRoutes(destination, RouteContext()) ?? Array.Empty<DHTDirectRoute>())
            {
                if (result.Count >= MaxDirectRoutes)
                {
                    break;
                }
                if (route != null)
                {
                    result.Add(route);
                }
            }
            return result;
        }

        /// <summary>Asks the route selector for Traversal nodes to punch through and discards those that cannot serve the destination.</summary>
        /// <param name="destination">The destination.</param>
        /// <returns>At most thirty-two distinct Traversal nodes other than this node and the destination.</returns>
        internal List<DHTTraversalNode> SelectTraversalNodes(DHTPeer destination)
        {
            List<DHTTraversalNode> registered;
            lock (_context.Gate)
            {
                registered = _sessions.TraversalNodesLocked();
            }
            var result = new List<DHTTraversalNode>();
            var seen = new HashSet<string>(StringComparer.Ordinal) { _context.NodeId, destination.NodeId };
            foreach (var traversal in _routeSelector.SelectTraversalNodes(destination, registered.AsReadOnly(), RouteContext()) ?? Array.Empty<DHTTraversalNode>())
            {
                if (result.Count >= MaxTraversalAttempts)
                {
                    break;
                }
                if (traversal != null && seen.Add(traversal.NodeId))
                {
                    result.Add(traversal);
                }
            }
            return result;
        }

        /// <summary>Captures the state passed to the route selector.</summary>
        /// <returns>The preferred transport, whether punching is permitted and the peer statistics.</returns>
        private DHTRouteContext RouteContext()
        {
            return new DHTRouteContext(_context.Options.PreferredTransport, _context.Options.EnableNatTraversal, _statistics.GetPeerStatistics);
        }
    }
}
