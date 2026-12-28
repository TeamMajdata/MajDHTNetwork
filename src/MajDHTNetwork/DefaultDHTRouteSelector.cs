using System;
using System.Collections.Generic;
using System.Net;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>
    /// The default route selection: the destination's observed endpoints, most recently observed first, then the destination's
    /// hinted Traversal nodes before those this node is registered with. Within each tier, routes and Traversal nodes with a lower measured
    /// packet loss rate come first, and equal rates keep their natural order.
    /// </summary>
    public sealed class DefaultDHTRouteSelector : IDHTRouteSelector
    {
        /// <summary>
        /// Lists the destination's observed endpoints, most recently observed first, each with the preferred and then the
        /// alternate transport; routes with the lowest measured loss come first and untried routes count as lossless.
        /// </summary>
        /// <param name="destination">The destination at its observed endpoints.</param>
        /// <param name="context">The local node's routing state and loss statistics.</param>
        /// <returns>The direct attempts in order.</returns>
        public IReadOnlyList<DHTDirectRoute> SelectDirectRoutes(DHTPeer destination, DHTRouteContext context)
        {
            var routes = new List<DHTDirectRoute>();
            for (var index = destination.Endpoints.Count - 1; index >= 0; index--)
            {
                AddDirectRoute(routes, destination.Endpoints[index], context.PreferredTransport);
                AddDirectRoute(routes, destination.Endpoints[index], context.AlternateTransport);
            }
            return OrderByLoss(routes, route => context.PacketLossRate(destination.NodeId, route));
        }

        /// <summary>
        /// Lists the destination's hints and then the other Traversal nodes this node is registered with, each group ordered by
        /// measured packet loss. Nothing is listed when NAT traversal is disabled.
        /// </summary>
        /// <param name="destination">The destination, whose contact carries its hints.</param>
        /// <param name="registeredTraversalNodes">The Traversal nodes that hold a live registration of the local node.</param>
        /// <param name="context">The local node's routing state and loss statistics.</param>
        /// <returns>The Traversal nodes in order.</returns>
        public IReadOnlyList<DHTTraversalNode> SelectTraversalNodes(DHTPeer destination, IReadOnlyList<DHTTraversalNode> registeredTraversalNodes,
            DHTRouteContext context)
        {
            if (!context.NatTraversalEnabled)
            {
                return Array.Empty<DHTTraversalNode>();
            }
            var result = OrderByLoss(new List<DHTTraversalNode>(destination.Hints), traversal => context.PacketLossRate(traversal.NodeId));
            var others = new List<DHTTraversalNode>();
            foreach (var traversal in registeredTraversalNodes)
            {
                var isHinted = result.Exists(hint => hint.NodeId == traversal.NodeId);
                if (!isHinted && traversal.NodeId != destination.NodeId)
                {
                    others.Add(traversal);
                }
            }
            result.AddRange(OrderByLoss(others, traversal => context.PacketLossRate(traversal.NodeId)));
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
