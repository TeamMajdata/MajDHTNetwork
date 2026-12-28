using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Exchanges envelopes with peers without assistance: over punched routes, hosted bindings and observed endpoints.</summary>
    internal sealed class DirectExchanger
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The authenticated exchange with one peer endpoint.</summary>
        private readonly PeerExchange _exchange;
        /// <summary>The registrations and forwarding sessions other nodes hold with this node.</summary>
        private readonly HostedRegistry _hosted;
        /// <summary>The authenticated punched routes.</summary>
        private readonly DirectRouteTable _routes;
        /// <summary>The bounded route selection.</summary>
        private readonly RoutePlanner _planner;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="hosted">The registrations and forwarding sessions other nodes hold with this node.</param>
        /// <param name="routes">The authenticated punched routes.</param>
        /// <param name="planner">The bounded route selection.</param>
        internal DirectExchanger(PeerLink link, HostedRegistry hosted, DirectRouteTable routes, RoutePlanner planner)
        {
            _context = link.Context;
            _exchange = link.Exchange;
            _hosted = hosted;
            _routes = routes;
            _planner = planner;
        }

        /// <summary>Uses an authenticated punched route or a hosted registration or session before trying the peer's observed endpoints.</summary>
        /// <param name="peer">The final peer at its observed endpoints.</param>
        /// <param name="envelope">The sealed request.</param>
        /// <param name="cancellationToken">The request lifetime.</param>
        /// <returns>
        /// The encrypted direct response and, when it arrived over one of the peer's observed endpoints, that endpoint.
        /// </returns>
        /// <exception cref="IOException">The contact expired or no route answered.</exception>
        /// <exception cref="OperationCanceledException">The request or node lifetime was cancelled.</exception>
        internal async Task<DirectExchange> ExchangeDirectAsync(DHTPeer peer, ReadOnlyMemory<byte> envelope, CancellationToken cancellationToken)
        {
            if (peer.IsExpired)
            {
                throw new IOException("The destination contact has expired.");
            }
            for (var attempt = 0; attempt < 2; attempt++)
            {
                var transport = attempt == 0 ? _context.Options.PreferredTransport : NodeContext.OtherTransport(_context.Options.PreferredTransport);
                ObservedRoute route;
                DirectRoute? punched;
                lock (_context.Gate)
                {
                    punched = _routes.FindLiveLocked(peer.NodeId, transport);
                    if (punched != null)
                    {
                        route = new ObservedRoute(punched.Endpoint, punched.ExpiresAt);
                    }
                    else if (!_hosted.TryGetHostedBindingLocked(peer.NodeId, transport, out route))
                    {
                        continue;
                    }
                }
                try
                {
                    // Punched routes and hosted bindings are mappings towards this node; they are not referred to others.
                    var response = await _exchange.ExchangeCountedAsync(peer, transport, route.Endpoint, envelope, cancellationToken).ConfigureAwait(false);
                    // The exchange refreshed the NAT state along the route, so the keepalive need not ping it for a while.
                    punched?.MarkActive();
                    return new DirectExchange(response, null);
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    lock (_context.Gate)
                    {
                        _routes.RemoveFailedLocked(peer.NodeId, transport, route.Endpoint);
                    }
                    _context.Log(LogLevel.Debug, "Previously introduced direct route failed: ", exception);
                }
            }
            Exception? last = null;
            foreach (var route in _planner.SelectDirectRoutes(peer))
            {
                try
                {
                    var response = await _exchange.ExchangeCountedAsync(peer, route.Transport, route.NetworkEndpoint, envelope, cancellationToken)
                        .ConfigureAwait(false);
                    return new DirectExchange(response, DHTEndpoint.Observed(route.Transport, route.NetworkEndpoint));
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception) || exception is OperationCanceledException
                    || exception is ObjectDisposedException)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _context.Lifetime.ThrowIfCancellationRequested();
                    last = exception;
                }
            }
            throw new IOException("No selected direct route responded.", last);
        }
    }
}
