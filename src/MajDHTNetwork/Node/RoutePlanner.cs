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
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The transmission statistics of contacted peers.</summary>
        private readonly PeerStatisticsStore _statistics;
        /// <summary>The sessions this node keeps with Traversal nodes.</summary>
        private readonly AssistantSessionTable _sessions;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The caller-supplied or default route selection.</summary>
        private readonly IDHTRouteSelector _routeSelector;
        /// <summary>The maximum direct routes attempted for one request.</summary>
        private const int MaxDirectRoutes = 16;
        /// <summary>The maximum Traversal nodes punched through for one request.</summary>
        private const int MaxTraversalAttempts = 32;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="sessions">The sessions this node keeps with Traversal nodes.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="routeSelector">The caller-supplied or default route selection.</param>
        internal RoutePlanner(PeerLink link, AssistantSessionTable sessions, PeerDirectory peers, IDHTRouteSelector routeSelector)
        {
            _context = link.Context;
            _contact = link.Contact;
            _statistics = link.Statistics;
            _sessions = sessions;
            _peers = peers;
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
        /// <returns>At most thirty-two distinct usable Traversal nodes.</returns>
        internal List<DHTPeer> SelectTraversalNodes(DHTPeer destination)
        {
            var known = new List<DHTPeer>();
            foreach (var peer in _peers.RoutedPeers(destination.NodeId, 256))
            {
                if (peer.NodeId != destination.NodeId && (peer.Capabilities & DHTCapabilities.Traversal) != 0)
                {
                    known.Add(peer);
                }
            }
            var result = new List<DHTPeer>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var traversal in _routeSelector.SelectTraversalNodes(destination, known.AsReadOnly(), RouteContext()) ?? Array.Empty<DHTPeer>())
            {
                if (result.Count >= MaxTraversalAttempts)
                {
                    break;
                }
                if (traversal == null)
                {
                    continue;
                }
                var isThirdParty = !traversal.IsExpired && traversal.NodeId != _context.NodeId && traversal.NodeId != destination.NodeId;
                var canIntroduce = isThirdParty && (traversal.Capabilities & DHTCapabilities.Traversal) != 0
                    && _context.HasRequiredWork(traversal.Contact);
                if (!canIntroduce || !seen.Add(traversal.NodeId))
                {
                    continue;
                }
                result.Add(traversal);
            }
            return result;
        }

        /// <summary>Captures the routing state passed to the route selector.</summary>
        /// <returns>A snapshot of the preferred transport, live traversal registrations and local reachability.</returns>
        private DHTRouteContext RouteContext()
        {
            lock (_context.Gate)
            {
                var isPubliclyReachable = _contact.CurrentLocked.Reachability == DHTReachability.Public;
                return new DHTRouteContext(_context.Options.PreferredTransport, _context.Options.EnableNatTraversal, _sessions.TraversalNodeIdsLocked(), _context.Options.BucketSize,
                    _statistics.GetPeerStatistics, isPubliclyReachable);
            }
        }
    }
}
