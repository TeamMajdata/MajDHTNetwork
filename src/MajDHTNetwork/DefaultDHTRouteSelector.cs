using System;
using System.Collections.Generic;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>
    /// The default route selection: the destination's observed endpoints, most recently observed first, then the destination's
    /// hinted Traversal nodes before other routed ones. Within each tier, routes and Traversal nodes with a lower measured
    /// packet loss rate come first, and equal rates keep their natural order.
    /// </summary>
    public sealed class DefaultDHTRouteSelector : IDHTRouteSelector
    {
        /// <summary>
        /// Lists the destination's observed endpoints, most recently observed first, each with the preferred and then the
        /// alternate transport; routes with the lowest measured loss come first and untried routes count as lossless. A private
        /// destination has no direct routes: its observed endpoints are NAT mappings that failed an independent dial-back.
        /// </summary>
        /// <param name="destination">The destination at its observed endpoints.</param>
        /// <param name="context">The local node's routing state and loss statistics.</param>
        /// <returns>The direct attempts in order.</returns>
        public IReadOnlyList<DHTDirectRoute> SelectDirectRoutes(DHTPeer destination, DHTRouteContext context)
        {
            var routes = new List<DHTDirectRoute>();
            if (destination.Reachability == DHTReachability.Private)
            {
                return routes;
            }
            for (var index = destination.Endpoints.Count - 1; index >= 0; index--)
            {
                AddDirectRoute(routes, destination.Endpoints[index], context.PreferredTransport);
                AddDirectRoute(routes, destination.Endpoints[index], context.AlternateTransport);
            }
            return OrderByLoss(routes, route => context.PacketLossRate(destination.NodeId, route));
        }

        /// <summary>
        /// Lists the destination's hints, then at most <see cref="DHTRouteContext.MaxPunchAttempts"/> Traversal nodes drawn from
        /// the nearest twice that many routed ones in random order, each group ordered by measured packet loss. Nothing is
        /// listed when NAT traversal is disabled, or when the destination reported an endpoint-dependent mapping and the local
        /// node is not public: such a mapping cannot be punched, so the destination has to connect to the local node in reverse.
        /// </summary>
        /// <param name="destination">The destination, whose contact carries its hints.</param>
        /// <param name="knownTraversalNodes">Routed Traversal nodes, nearest to the destination first.</param>
        /// <param name="context">The local node's routing state and loss statistics.</param>
        /// <returns>The Traversal nodes in order.</returns>
        public IReadOnlyList<DHTPeer> SelectTraversalNodes(DHTPeer destination, IReadOnlyList<DHTPeer> knownTraversalNodes, DHTRouteContext context)
        {
            var canOpenPath = !destination.HasEndpointDependentMapping || context.IsPubliclyReachable;
            if (!context.NatTraversalEnabled || !canOpenPath)
            {
                return Array.Empty<DHTPeer>();
            }
            var selected = new HashSet<string>(StringComparer.Ordinal);
            var hints = new List<DHTPeer>();
            foreach (var hint in destination.Hints)
            {
                if (selected.Add(hint.NodeId))
                {
                    hints.Add(hint);
                }
            }
            var result = OrderByLoss(hints, traversal => context.PacketLossRate(traversal.NodeId));
            var routed = new List<DHTPeer>();
            foreach (var traversal in knownTraversalNodes)
            {
                if (routed.Count >= context.MaxPunchAttempts * 2)
                {
                    break;
                }
                var canIntroduce = traversal.NodeId != destination.NodeId && (traversal.Capabilities & DHTCapabilities.Traversal) != 0;
                if (canIntroduce && selected.Add(traversal.NodeId))
                {
                    routed.Add(traversal);
                }
            }
            // Shuffling the nearest candidates before the stable loss ordering randomizes ties, so identities minted near a
            // destination cannot predictably capture its introductions.
            Crypto.Shuffle(routed);
            var ordered = OrderByLoss(routed, traversal => context.PacketLossRate(traversal.NodeId));
            for (var index = 0; index < ordered.Count && index < context.MaxPunchAttempts; index++)
            {
                result.Add(ordered[index]);
            }
            return result;
        }

        /// <summary>Stably orders items by ascending loss rate, so equal rates keep their original order.</summary>
        /// <typeparam name="T">The item type.</typeparam>
        /// <param name="items">The items in their natural order.</param>
        /// <param name="lossRate">Gets an item's loss rate.</param>
        /// <returns>A new ordered list.</returns>
        private static List<T> OrderByLoss<T>(List<T> items, Func<T, double> lossRate)
        {
            var keyed = new List<(double Loss, int Index, T Item)>(items.Count);
            for (var index = 0; index < items.Count; index++)
            {
                keyed.Add((lossRate(items[index]), index, items[index]));
            }
            keyed.Sort((left, right) => left.Loss != right.Loss ? left.Loss.CompareTo(right.Loss) : left.Index.CompareTo(right.Index));
            var result = new List<T>(keyed.Count);
            foreach (var entry in keyed)
            {
                result.Add(entry.Item);
            }
            return result;
        }

        /// <summary>Adds the direct attempt for one transport when the node was observed over it at the endpoint.</summary>
        /// <param name="routes">The routes under construction.</param>
        /// <param name="endpoint">The observed endpoint.</param>
        /// <param name="transport">The transport.</param>
        private static void AddDirectRoute(List<DHTDirectRoute> routes, DHTEndpoint endpoint, DHTTransport transport)
        {
            var port = endpoint.Port(transport);
            if (port != 0)
            {
                routes.Add(new DHTDirectRoute(new IPEndPoint(endpoint.NetworkAddress, port), transport));
            }
        }
    }
}
