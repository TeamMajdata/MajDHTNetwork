using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Transport;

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
        /// <summary>The registrations other nodes hold with this node.</summary>
        private readonly HostedRegistry _hosted;
        /// <summary>The authenticated punched routes.</summary>
        private readonly DirectRouteTable _routes;
        /// <summary>The bounded route selection.</summary>
        private readonly RoutePlanner _planner;
        /// <summary>The transmission statistics of contacted peers.</summary>
        private readonly PeerStatisticsStore _statistics;
        /// <summary>The exchanges reserved for lookups.</summary>
        private readonly LookupSlots _slots;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="hosted">The registrations other nodes hold with this node.</param>
        /// <param name="routes">The authenticated punched routes.</param>
        /// <param name="planner">The bounded route selection.</param>
        /// <param name="slots">The exchanges reserved for lookups.</param>
        internal DirectExchanger(PeerLink link, HostedRegistry hosted, DirectRouteTable routes, RoutePlanner planner, LookupSlots slots)
        {
            _context = link.Context;
            _exchange = link.Exchange;
            _hosted = hosted;
            _routes = routes;
            _planner = planner;
            _statistics = link.Statistics;
            _slots = slots;
        }

        /// <summary>Uses an authenticated punched route or a hosted registration or session before trying the peer's observed endpoints.</summary>
        /// <param name="peer">The final peer at its observed endpoints.</param>
        /// <param name="envelope">The sealed request.</param>
        /// <param name="routing">Whether the routes are tried one after another or raced against each other's silence.</param>
        /// <param name="cancellationToken">The request lifetime.</param>
        /// <returns>
        /// The encrypted direct response and, when it arrived over one of the peer's observed endpoints, that endpoint.
        /// </returns>
        /// <exception cref="IOException">The contact expired or no route answered.</exception>
        /// <exception cref="OperationCanceledException">The request or node lifetime was cancelled.</exception>
        internal async Task<DirectExchange> ExchangeDirectAsync(DHTPeer peer, ReadOnlyMemory<byte> envelope, RequestRouting routing,
            CancellationToken cancellationToken)
        {
            if (peer.IsExpired)
            {
                throw new IOException("The destination contact has expired.");
            }
            var candidates = Candidates(peer);
            if (routing == RequestRouting.DirectOnly)
            {
                return await RaceAsync(peer, candidates, envelope, cancellationToken).ConfigureAwait(false);
            }
            Exception? last = null;
            foreach (var candidate in candidates)
            {
                try
                {
                    return await TryCandidateAsync(peer, candidate, envelope, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (IsRouteFailure(exception))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _context.Lifetime.ThrowIfCancellationRequested();
                    last = exception;
                }
            }
            throw new IOException("No selected direct route responded.", last);
        }

        /// <summary>Lists the direct routes to a peer: per transport its punched route or hosted binding, then its observed endpoints.</summary>
        /// <param name="peer">The final peer at its observed endpoints.</param>
        /// <returns>The routes in the order to try them.</returns>
        private List<DirectCandidate> Candidates(DHTPeer peer)
        {
            var result = new List<DirectCandidate>();
            var preferred = _context.Options.PreferredTransport;
            lock (_context.Gate)
            {
                foreach (var transport in new[] { preferred, NodeContext.OtherTransport(preferred) })
                {
                    var punched = _routes.FindLiveLocked(peer.NodeId, transport);
                    if (punched != null)
                    {
                        result.Add(new DirectCandidate(transport, punched.Endpoint, true, punched));
                    }
                    else if (_hosted.TryGetHostedBindingLocked(peer.NodeId, transport, out var binding))
                    {
                        result.Add(new DirectCandidate(transport, binding.Endpoint, true, null));
                    }
                }
            }
            foreach (var route in _planner.SelectDirectRoutes(peer))
            {
                result.Add(new DirectCandidate(route.Transport, route.NetworkEndpoint, false, null));
            }
            return result;
        }

        /// <summary>
        /// Starts the next route whenever the running ones failed or stayed silent for a while, and returns the first answer.
        /// Requests are idempotent for the recipient, which answers identical copies with one cached reply.
        /// </summary>
        /// <param name="peer">The final peer.</param>
        /// <param name="candidates">The routes in the order to start them.</param>
        /// <param name="envelope">The sealed request.</param>
        /// <param name="cancellationToken">The request lifetime.</param>
        /// <returns>The first encrypted response.</returns>
        /// <exception cref="IOException">No route answered.</exception>
        /// <exception cref="OperationCanceledException">The request or node lifetime was cancelled.</exception>
        private async Task<DirectExchange> RaceAsync(DHTPeer peer, List<DirectCandidate> candidates, ReadOnlyMemory<byte> envelope,
            CancellationToken cancellationToken)
        {
            using var race = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var running = new List<DirectAttempt>();
            var next = 0;
            Exception? last = null;
            try
            {
                while (true)
                {
                    var hasMore = next < candidates.Count;
                    if (running.Count == 0)
                    {
                        if (!hasMore)
                        {
                            throw new IOException("No selected direct route responded.", last);
                        }
                        running.Add(new DirectAttempt(candidates[next], TryCandidateAsync(peer, candidates[next], envelope, race.Token)));
                        next++;
                        continue;
                    }
                    var ended = await FirstEndedAsync(running, hasMore ? _slots.SilenceLimit : Timeout.InfiniteTimeSpan).ConfigureAwait(false);
                    if (ended == null)
                    {
                        // A silent route only gets company while lookups have exchanges to spare.
                        if (_slots.TryAcquire())
                        {
                            running.Add(new DirectAttempt(candidates[next], TryWithSlotAsync(peer, candidates[next], envelope, race.Token)));
                            next++;
                        }
                        continue;
                    }
                    try
                    {
                        var response = await ended.Work.ConfigureAwait(false);
                        RecordSilentRoutes(peer, running, ended);
                        running.Remove(ended);
                        return response;
                    }
                    catch (Exception exception) when (IsRouteFailure(exception))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        _context.Lifetime.ThrowIfCancellationRequested();
                        running.Remove(ended);
                        last = exception;
                    }
                }
            }
            finally
            {
                race.Cancel();
                foreach (var loser in running)
                {
                    await DiscardAsync(loser).ConfigureAwait(false);
                }
            }
        }

        /// <summary>Waits until one attempt ends or all of them stayed silent for a while.</summary>
        /// <param name="running">The attempts.</param>
        /// <param name="silenceLimit">How long to wait, or an infinite time.</param>
        /// <returns>The first ended attempt, or null when the time ran out.</returns>
        private static async Task<DirectAttempt?> FirstEndedAsync(List<DirectAttempt> running, TimeSpan silenceLimit)
        {
            using var timer = new CancellationTokenSource();
            var waits = new List<Task>(running.Count + 1);
            foreach (var attempt in running)
            {
                waits.Add(attempt.Work);
            }
            waits.Add(Task.Delay(silenceLimit, timer.Token));
            var first = await Task.WhenAny(waits).ConfigureAwait(false);
            timer.Cancel();
            return running.Find(attempt => attempt.Work == first);
        }

        /// <summary>
        /// Counts the routes that were still silent when a later one answered as lossy, so that the next request to the peer
        /// starts with the route that works.
        /// </summary>
        /// <param name="peer">The final peer.</param>
        /// <param name="running">The attempts in the order they were started, including the answered one.</param>
        /// <param name="answered">The attempt that answered.</param>
        private void RecordSilentRoutes(DHTPeer peer, List<DirectAttempt> running, DirectAttempt answered)
        {
            foreach (var attempt in running)
            {
                if (attempt == answered)
                {
                    return;
                }
                var counter = new TransmissionCounter();
                counter.Dropped();
                _statistics.RecordTransmissions(peer.NodeId, attempt.Candidate.Transport, attempt.Candidate.Endpoint, counter);
            }
        }

        /// <summary>Waits for a cancelled attempt and releases the answer it may still have received.</summary>
        /// <param name="attempt">The attempt.</param>
        /// <returns>Completion after the attempt ended.</returns>
        private async Task DiscardAsync(DirectAttempt attempt)
        {
            try
            {
                var late = await attempt.Work.ConfigureAwait(false);
                late.Response.Dispose();
            }
            catch (Exception exception) when (IsRouteFailure(exception))
            {
                _context.Log(LogLevel.Debug, "A superseded direct route ended: ", exception);
            }
        }

        /// <summary>Exchanges over one route while holding an already acquired lookup slot.</summary>
        /// <param name="peer">The final peer.</param>
        /// <param name="candidate">The route.</param>
        /// <param name="envelope">The sealed request.</param>
        /// <param name="cancellationToken">The race lifetime.</param>
        /// <returns>The encrypted response.</returns>
        /// <exception cref="IOException">The route did not answer.</exception>
        private async Task<DirectExchange> TryWithSlotAsync(DHTPeer peer, DirectCandidate candidate, ReadOnlyMemory<byte> envelope,
            CancellationToken cancellationToken)
        {
            try
            {
                return await TryCandidateAsync(peer, candidate, envelope, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _slots.Release();
            }
        }

        /// <summary>Exchanges over one route and forgets a punched route that failed.</summary>
        /// <param name="peer">The final peer.</param>
        /// <param name="candidate">The route.</param>
        /// <param name="envelope">The sealed request.</param>
        /// <param name="cancellationToken">The request lifetime.</param>
        /// <returns>The encrypted response.</returns>
        /// <exception cref="IOException">The route did not answer.</exception>
        /// <exception cref="OperationCanceledException">The request or node lifetime was cancelled.</exception>
        private async Task<DirectExchange> TryCandidateAsync(DHTPeer peer, DirectCandidate candidate, ReadOnlyMemory<byte> envelope,
            CancellationToken cancellationToken)
        {
            try
            {
                var response = await _exchange.ExchangeCountedAsync(peer, candidate.Transport, candidate.Endpoint, envelope, cancellationToken)
                    .ConfigureAwait(false);
                // The exchange refreshed the NAT state along a punched route, so the keepalive need not ping it for a while.
                candidate.Punched?.MarkActive();
                // Mappings lead towards this node only; they are not referred to others.
                var observed = candidate.IsMapping ? null : DHTEndpoint.Observed(candidate.Transport, candidate.Endpoint);
                return new DirectExchange(response, observed, candidate.Endpoint.Address);
            }
            catch (Exception exception) when (candidate.IsMapping && PeerExchange.IsPeerFailure(exception)
                && !(exception is OutgoingLimitException))
            {
                cancellationToken.ThrowIfCancellationRequested();
                lock (_context.Gate)
                {
                    _routes.RemoveFailedLocked(peer.NodeId, candidate.Transport, candidate.Endpoint);
                }
                _context.Log(LogLevel.Debug, "Previously introduced direct route failed: ", exception);
                throw;
            }
        }

        /// <summary>Identifies the failures of one route after which another one may be tried.</summary>
        /// <param name="exception">The failure.</param>
        /// <returns>Whether the failure concerns the route only.</returns>
        private static bool IsRouteFailure(Exception exception)
        {
            return PeerExchange.IsPeerFailure(exception) || exception is OperationCanceledException || exception is ObjectDisposedException;
        }
    }
}
