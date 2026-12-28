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
        /// <summary>The sessions this node keeps with Traversal nodes and Forwarders.</summary>
        private readonly AssistantSessionTable _sessions;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The caller-supplied or default route selection.</summary>
        private readonly IDHTRouteSelector _routeSelector;
        /// <summary>The maximum direct routes attempted for one request.</summary>
        private const int MaxDirectRoutes = 16;
        /// <summary>The maximum assisted routes attempted for one request.</summary>
        private const int MaxAssistedRoutes = 32;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="sessions">The sessions this node keeps with Traversal nodes and Forwarders.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="routeSelector">The caller-supplied or default route selection.</param>
        internal RoutePlanner(PeerLink link, AssistantSessionTable sessions, PeerDirectory peers, IDHTRouteSelector routeSelector)
        {
            _context = link.Context;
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

        /// <summary>Asks the route selector for assisted attempts and discards assistants that cannot serve the destination.</summary>
        /// <param name="destination">The destination.</param>
        /// <returns>At most thirty-two distinct usable assisted routes.</returns>
        internal List<DHTAssistedRoute> SelectAssistedRoutes(DHTPeer destination)
        {
            const DHTCapabilities assisting = DHTCapabilities.Traversal | DHTCapabilities.Forwarder;
            var known = new List<DHTPeer>();
            foreach (var peer in _peers.RoutedPeers(destination.NodeId, 256))
            {
                if (peer.NodeId != destination.NodeId && (peer.Capabilities & assisting) != 0)
                {
                    known.Add(peer);
                }
            }
            var result = new List<DHTAssistedRoute>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var route in _routeSelector.SelectAssistedRoutes(destination, known.AsReadOnly(), RouteContext()) ?? Array.Empty<DHTAssistedRoute>())
            {
                if (result.Count >= MaxAssistedRoutes)
                {
                    break;
                }
                var assistant = route?.Assistant;
                if (assistant == null)
                {
                    continue;
                }
                var isThirdParty = !assistant.IsExpired && assistant.NodeId != _context.NodeId && assistant.NodeId != destination.NodeId;
                var canAssist = isThirdParty && (assistant.Capabilities & assisting) != 0 && _context.HasRequiredWork(assistant.Contact);
                if (!canAssist || !seen.Add(assistant.NodeId))
                {
                    continue;
                }
                result.Add(route!);
            }
            return result;
        }

        /// <summary>Captures the routing state passed to the route selector.</summary>
        /// <returns>A snapshot of the preferred transport and live traversal registrations.</returns>
        private DHTRouteContext RouteContext()
        {
            lock (_context.Gate)
            {
                return new DHTRouteContext(_context.Options.PreferredTransport, _context.Options.EnableNatTraversal, _sessions.TraversalNodeIdsLocked(), _context.Options.BucketSize,
                    _statistics.GetPeerStatistics);
            }
        }
    }
}
