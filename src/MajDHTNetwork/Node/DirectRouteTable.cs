using System;
using System.Collections.Generic;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds the bounded, expiring punched routes to peers, at most one per peer and transport.</summary>
    internal sealed class DirectRouteTable
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The recently authenticated punched routes indexed by peer and transport, kept open by the route keepalive.</summary>
        private readonly Dictionary<(string, DHTTransport), DirectRoute> _directRoutes = new Dictionary<(string, DHTTransport), DirectRoute>();

        /// <summary>Creates a table without routes.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        internal DirectRouteTable(NodeContext context)
        {
            _context = context;
        }

        /// <summary>Checks whether this node holds an unexpired punched route to a peer over one transport.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <param name="transport">The transport of the route.</param>
        /// <returns>Whether such a route is retained.</returns>
        internal bool HasDirectRoute(string nodeId, DHTTransport transport)
        {
            lock (_context.Gate)
            {
                return _directRoutes.TryGetValue((nodeId, transport), out var route) && route.ExpiresAt > DateTimeOffset.UtcNow;
            }
        }

        /// <summary>Finds the unexpired route to a peer over one transport and forgets an expired one.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <param name="transport">The transport of the route.</param>
        /// <returns>The live route, or null.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal DirectRoute? FindLiveLocked(string nodeId, DHTTransport transport)
        {
            var key = (nodeId, transport);
            if (_directRoutes.TryGetValue(key, out var route) && route.ExpiresAt > DateTimeOffset.UtcNow)
            {
                return route;
            }
            _directRoutes.Remove(key);
            return null;
        }

        /// <summary>Records an authenticated route while bounding cache retention.</summary>
        /// <param name="peer">The authenticated final peer.</param>
        /// <param name="transport">The transport that reached it.</param>
        /// <param name="endpoint">Its verified socket endpoint.</param>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void RememberDirectRouteLocked(DHTContact peer, DHTTransport transport, IPEndPoint endpoint)
        {
            var key = (peer.NodeId, transport);
            if (!_directRoutes.ContainsKey(key) && _directRoutes.Count >= _context.Options.MaxNatRegistrations)
            {
                (string, DHTTransport)? oldest = null;
                var expiry = DateTimeOffset.MaxValue;
                foreach (var entry in _directRoutes)
                {
                    if (entry.Value.ExpiresAt < expiry)
                    {
                        oldest = entry.Key;
                        expiry = entry.Value.ExpiresAt;
                    }
                }
                if (oldest.HasValue)
                {
                    _directRoutes.Remove(oldest.Value);
                }
            }
            var expiresAt = DateTimeOffset.UtcNow.AddMinutes(5);
            _directRoutes[key] = new DirectRoute(peer, NetworkScope.CopyEndpoint(endpoint), expiresAt < peer.ExpiresAt ? expiresAt : peer.ExpiresAt);
        }

        /// <summary>
        /// Marks every unexpired punched route that has been idle for at least one check period, has no keepalive in flight and
        /// whose latest answered keepalive was not sent at the previous check.
        /// </summary>
        /// <param name="now">The time of this check.</param>
        /// <param name="period">The time between two checks, which is also the minimum idle time of a route to ping.</param>
        /// <returns>The claimed routes, most idle first, so that the outgoing exchange limit admits the most urgent ones.</returns>
        internal List<((string, DHTTransport) Key, DirectRoute Route)> ClaimIdleDirectRoutes(DateTimeOffset now, TimeSpan period)
        {
            var due = new List<((string, DHTTransport) Key, DirectRoute Route)>();
            // A route pinged at the previous check has been idle for almost exactly one period, so its idle time alone would
            // leave it to timer lateness and round-trip time whether it is pinged again. Half a period separates the checks.
            var keepAliveSpacing = TimeSpan.FromTicks(period.Ticks * 3 / 2);
            lock (_context.Gate)
            {
                foreach (var entry in _directRoutes)
                {
                    var route = entry.Value;
                    var canBePinged = !route.KeepAliveInFlight && route.ExpiresAt > now;
                    var isIdle = now - route.LastActivity >= period;
                    var wasJustPinged = now - route.LastKeepAlive < keepAliveSpacing;
                    if (canBePinged && isIdle && !wasJustPinged)
                    {
                        route.KeepAliveInFlight = true;
                        due.Add((entry.Key, route));
                    }
                }
            }
            due.Sort((left, right) => left.Route.LastActivity.CompareTo(right.Route.LastActivity));
            return due;
        }

        /// <summary>Forgets a route unless another one replaced it.</summary>
        /// <param name="key">The peer and transport of the route.</param>
        /// <param name="route">The route to forget.</param>
        /// <returns>Whether the route was retained until now.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal bool RemoveLocked((string, DHTTransport) key, DirectRoute route)
        {
            if (!_directRoutes.TryGetValue(key, out var current) || !ReferenceEquals(current, route))
            {
                return false;
            }
            _directRoutes.Remove(key);
            return true;
        }

        /// <summary>Forgets the route to a peer over one transport if it still leads to an endpoint that failed.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <param name="transport">The transport of the route.</param>
        /// <param name="endpoint">The endpoint that failed.</param>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void RemoveFailedLocked(string nodeId, DHTTransport transport, IPEndPoint endpoint)
        {
            var key = (nodeId, transport);
            if (_directRoutes.TryGetValue(key, out var current) && current.Endpoint.Equals(endpoint))
            {
                _directRoutes.Remove(key);
            }
        }

        /// <summary>Forgets every expired route.</summary>
        /// <param name="now">The current time.</param>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void PruneLocked(DateTimeOffset now)
        {
            var routes = new List<(string, DHTTransport)>();
            foreach (var entry in _directRoutes)
            {
                if (entry.Value.ExpiresAt <= now)
                {
                    routes.Add(entry.Key);
                }
            }
            foreach (var key in routes)
            {
                _directRoutes.Remove(key);
            }
        }
    }
}
