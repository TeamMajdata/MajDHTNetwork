using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Keeps punched routes open while they are idle and drops those that stopped answering.</summary>
    internal sealed class RouteKeepAlive
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The owned socket listeners and exchange implementation.</summary>
        private readonly SocketTransport _transport;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The authenticated exchange with one peer endpoint.</summary>
        private readonly PeerExchange _exchange;
        /// <summary>The transmission statistics of contacted peers.</summary>
        private readonly PeerStatisticsStore _statistics;
        /// <summary>The authenticated punched routes.</summary>
        private readonly DirectRouteTable _routes;
        /// <summary>The consecutive failed keepalives, each of which reached the network, after which a punched route is dropped.</summary>
        private const int KeepAliveFailureLimit = 2;
        /// <summary>The loop that keeps punched routes open while they are idle.</summary>
        private Task _routeKeepAlive = Task.CompletedTask;
        /// <summary>Gets the keepalive loop, which completes after node shutdown.</summary>
        internal Task Work => _routeKeepAlive;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="routes">The authenticated punched routes.</param>
        internal RouteKeepAlive(PeerLink link, DirectRouteTable routes)
        {
            _context = link.Context;
            _transport = link.Transport;
            _contact = link.Contact;
            _exchange = link.Exchange;
            _statistics = link.Statistics;
            _routes = routes;
        }

        /// <summary>Starts the keepalive loop of punched routes, which only exist while NAT traversal is enabled.</summary>
        /// <remarks>The caller starts the node and calls this once.</remarks>
        internal void StartRouteKeepAlive()
        {
            if (_context.Options.EnableNatTraversal)
            {
                _routeKeepAlive = KeepDirectRoutesAliveAsync();
            }
        }

        /// <summary>
        /// Wakes every half <see cref="DHTNodeOptions.NatKeepAliveInterval"/> and pings each punched route that has carried no
        /// successful exchange for at least half an interval, most idle first, but not at the wake-up right after an answered
        /// keepalive, so an idle route is pinged once per interval. NAT mappings, stateful firewalls and TCP sessions
        /// expire after a period without traffic, and the peer behind them can then only be reached by punching again; a route
        /// therefore never stays idle much longer than one interval. Routes in use are not pinged.
        /// </summary>
        /// <returns>Completion after node shutdown, once every started keepalive has finished.</returns>
        private async Task KeepDirectRoutesAliveAsync()
        {
            var tick = TimeSpan.FromTicks(_context.Options.NatKeepAliveInterval.Ticks / 2);
            var pending = new List<Task>();
            try
            {
                while (!_context.Lifetime.IsCancellationRequested)
                {
                    await Task.Delay(tick, _context.Lifetime).ConfigureAwait(false);
                    pending.RemoveAll(work => work.IsCompleted);
                    foreach (var due in _routes.ClaimIdleDirectRoutes(DateTimeOffset.UtcNow, tick))
                    {
                        pending.Add(KeepDirectRouteAliveAsync(due.Key, due.Route));
                    }
                }
            }
            catch (OperationCanceledException) when (_context.Lifetime.IsCancellationRequested)
            {
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Warning, "Direct route keepalive loop stopped: ", exception);
            }
            finally
            {
                // Every keepalive observes its own failures, so waiting here only drains them before shutdown completes.
                await Task.WhenAll(pending).ConfigureAwait(false);
            }
        }

        /// <summary>
        /// Sends one authenticated Ping over a punched route. Its request and response pass every NAT and firewall on the route
        /// in both directions and, over TCP, renew the punched session's idle lifetime at both ends. A Ping that fails after
        /// reaching the network counts against the route, which is dropped after <see cref="KeepAliveFailureLimit"/> consecutive
        /// failures so that the next request falls back to an assisted route at once; a Ping that this node could not even send,
        /// because its outgoing exchange limit was reached, does not count.
        /// </summary>
        /// <param name="key">The peer and transport of the route.</param>
        /// <param name="route">The claimed route.</param>
        /// <returns>Completion after the route state was updated; failures are logged, never thrown.</returns>
        private async Task KeepDirectRouteAliveAsync((string, DHTTransport) key, DirectRoute route)
        {
            var transport = key.Item2;
            var sentAt = DateTimeOffset.UtcNow;
            var counter = new TransmissionCounter();
            var succeeded = false;
            try
            {
                var request = new Packet(_contact.LocalContact, Crypto.Random(16), (byte)Operation.Ping, ReadOnlyMemory<byte>.Empty);
                var encoded = await _transport.ExchangeAtAsync(transport, route.Endpoint, request.Seal(_context.Identity, route.Peer), _context.Lifetime, counter)
                    .ConfigureAwait(false);
                using var response = _exchange.AuthenticateResponse(encoded, route.Peer, request);
                ResponseStatus.ReadResult(response.Packet.Body);
                succeeded = true;
            }
            catch (Exception exception) when (PeerExchange.IsPeerFailure(exception) || exception is OperationCanceledException || exception is ObjectDisposedException)
            {
                if (!_context.Lifetime.IsCancellationRequested)
                {
                    _context.Log(LogLevel.Debug, "Direct route keepalive failed: ", exception);
                }
            }
            finally
            {
                _statistics.RecordTransmissions(route.Peer.NodeId, transport, route.Endpoint, counter);
            }
            lock (_context.Gate)
            {
                route.KeepAliveInFlight = false;
                if (succeeded)
                {
                    route.KeepAliveFailures = 0;
                    route.LastKeepAlive = sentAt;
                    route.MarkActive();
                    return;
                }
                if (counter.Sent == 0 || _context.Lifetime.IsCancellationRequested)
                {
                    return;
                }
                route.KeepAliveFailures++;
                if (route.KeepAliveFailures < KeepAliveFailureLimit || !_routes.RemoveLocked(key, route))
                {
                    return;
                }
            }
            _context.Log(LogLevel.Information, transport == DHTTransport.Tcp
                ? "Dropped a punched TCP route that stopped answering keepalives."
                : "Dropped a punched UDP route that stopped answering keepalives.");
        }
    }
}
