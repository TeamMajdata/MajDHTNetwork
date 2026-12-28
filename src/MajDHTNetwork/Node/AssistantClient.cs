using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Registers this node with Traversal nodes and Forwarders and keeps those sessions alive until shutdown.</summary>
    internal sealed class AssistantClient
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The sessions this node keeps with Traversal nodes and Forwarders.</summary>
        private readonly AssistantSessionTable _sessions;
        /// <summary>The pinned requests to Traversal nodes and Forwarders.</summary>
        private readonly AssistantRequester _requester;
        /// <summary>The active direct introductions.</summary>
        private readonly PunchSessions _punches;
        /// <summary>The dial-back checks of this node's public reachability.</summary>
        private readonly ReachabilityChecker _reachability;
        /// <summary>The immutable empty-poll arguments reused by every registration refresh.</summary>
        private static readonly byte[] s_traversalRegistration = new byte[] { (byte)TraversalAction.Register };
        /// <summary>The immutable session arguments reused by every forwarding session refresh.</summary>
        private static readonly byte[] s_forwardSession = new byte[] { (byte)ForwardAction.Session };

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="sessions">The sessions this node keeps with Traversal nodes and Forwarders.</param>
        /// <param name="requester">The pinned requests to Traversal nodes and Forwarders.</param>
        /// <param name="punches">The active direct introductions.</param>
        /// <param name="reachability">The dial-back checks of this node's public reachability.</param>
        internal AssistantClient(PeerLink link, AssistantSessionTable sessions, AssistantRequester requester,
            PunchSessions punches, ReachabilityChecker reachability)
        {
            _context = link.Context;
            _contact = link.Contact;
            _sessions = sessions;
            _requester = requester;
            _punches = punches;
            _reachability = reachability;
        }

        /// <inheritdoc cref="MajDHTNode.RegisterTraversalAsync(DHTPeer, CancellationToken)" />
        internal async Task RegisterTraversalAsync(DHTPeer traversal, CancellationToken cancellationToken)
        {
            _requester.ValidateAssistant(traversal, DHTCapabilities.Traversal);
            using var cancellation = _context.OperationCancellation(cancellationToken);
            if (!_context.Options.EnableNatTraversal)
            {
                throw new InvalidOperationException("NAT traversal is disabled.");
            }
            if (!_sessions.ReserveTraversal(traversal))
            {
                return;
            }
            var registrations = 0;
            foreach (var transport in new[] { _context.Options.PreferredTransport, NodeContext.OtherTransport(_context.Options.PreferredTransport) })
            {
                if (!_requester.SupportsAssistantTransport(traversal, transport))
                {
                    continue;
                }
                try
                {
                    traversal = await RegisterTraversalTransportAsync(traversal, transport, true, cancellation.Token).ConfigureAwait(false);
                    registrations++;
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                {
                    cancellation.Token.ThrowIfCancellationRequested();
                    _context.Log(LogLevel.Debug, "Traversal transport registration failed: ", exception);
                }
            }
            if (registrations == 0)
            {
                throw new IOException("No common transport registered with the Traversal node.");
            }
            lock (_context.Gate)
            {
                cancellation.Token.ThrowIfCancellationRequested();
                var session = _sessions.AddTraversalLocked(traversal);
                if (session == null)
                {
                    return;
                }
                session.Work = PollTraversalNodeAsync(session);
                _contact.RefreshLocalContactLocked();
            }
            _context.Log(LogLevel.Information, "Traversal registration established.");
            _reachability.TriggerReachabilityCheck();
        }

        /// <inheritdoc cref="MajDHTNode.RegisterForwarderAsync(DHTPeer, CancellationToken)" />
        internal async Task RegisterForwarderAsync(DHTPeer forwarder, CancellationToken cancellationToken)
        {
            _requester.ValidateAssistant(forwarder, DHTCapabilities.Forwarder);
            using var cancellation = _context.OperationCancellation(cancellationToken);
            if (!_context.Options.EnableNatTraversal)
            {
                throw new InvalidOperationException("NAT traversal is disabled.");
            }
            if (!_sessions.ReserveForwarder(forwarder))
            {
                return;
            }
            var sessions = 0;
            foreach (var transport in new[] { _context.Options.PreferredTransport, NodeContext.OtherTransport(_context.Options.PreferredTransport) })
            {
                if (!_requester.SupportsAssistantTransport(forwarder, transport))
                {
                    continue;
                }
                try
                {
                    forwarder = await OpenForwardSessionAsync(forwarder, transport, cancellation.Token).ConfigureAwait(false);
                    sessions++;
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                {
                    cancellation.Token.ThrowIfCancellationRequested();
                    _context.Log(LogLevel.Debug, "Forwarding session transport failed: ", exception);
                }
            }
            if (sessions == 0)
            {
                throw new IOException("No common transport opened a forwarding session.");
            }
            lock (_context.Gate)
            {
                cancellation.Token.ThrowIfCancellationRequested();
                var session = _sessions.AddForwarderLocked(forwarder);
                if (session == null)
                {
                    return;
                }
                session.Work = MaintainAssistantSessionAsync(session, "Forwarding session refresh failed: ", OpenForwardSessionAsync);
                _contact.RefreshLocalContactLocked();
            }
            _context.Log(LogLevel.Information, "Forwarding session established.");
        }

        /// <summary>
        /// Registers with a bootstrap node that coordinates traversal and opens a forwarding session when it forwards traffic,
        /// while the respective limits leave room, logging rather than failing on errors.
        /// </summary>
        /// <param name="bootstrap">The authenticated bootstrap peer.</param>
        /// <param name="cancellationToken">Cancels registration.</param>
        /// <returns>Completion after the registration attempts.</returns>
        /// <exception cref="OperationCanceledException">Registration was cancelled.</exception>
        internal async Task RegisterBootstrapAssistantsAsync(DHTPeer bootstrap, CancellationToken cancellationToken)
        {
            if ((bootstrap.Capabilities & DHTCapabilities.Traversal) != 0 && _sessions.HasTraversalRoom())
            {
                try
                {
                    await RegisterTraversalAsync(bootstrap, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _context.Log(LogLevel.Warning, "Bootstrap traversal registration failed: ", exception);
                }
            }
            if ((bootstrap.Capabilities & DHTCapabilities.Forwarder) != 0 && _sessions.HasForwarderRoom())
            {
                try
                {
                    await RegisterForwarderAsync(bootstrap, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _context.Log(LogLevel.Warning, "Bootstrap forwarding session failed: ", exception);
                }
            }
        }

        /// <summary>Registers or refreshes an observed mapping with a Traversal node and starts a queued introduction.</summary>
        /// <param name="traversal">The Traversal node.</param>
        /// <param name="transport">The mapping to register.</param>
        /// <param name="recordObservation">
        /// Whether the observed endpoint counts towards the external-address vote. It must not for a Traversal node taken from
        /// another peer's hints, because that peer would then choose who votes.
        /// </param>
        /// <param name="cancellationToken">The bounded registration lifetime.</param>
        /// <returns>The Traversal node with its freshly authenticated contact.</returns>
        internal async Task<DHTPeer> RegisterTraversalTransportAsync(DHTPeer traversal, DHTTransport transport, bool recordObservation,
            CancellationToken cancellationToken)
        {
            var response = await _requester.RequestAssistantAsync(traversal, Operation.Traversal, transport, s_traversalRegistration, cancellationToken).ConfigureAwait(false);
            using var body = response.Body;
            using var reader = new Wire(body.Bytes);
            var poll = TraversalMessage.ReadPollResponse(reader);
            if (recordObservation)
            {
                _contact.RecordObservation(response.Peer, response.Endpoint.Address, transport, poll.Observed);
            }
            PunchInvitation? invitation = poll.Introduction.HasValue ? _punches.ToPunchInvitation(poll.Introduction.Value, transport) : null;
            if (invitation.HasValue)
            {
                _punches.StartPunchSession(invitation.Value, _context.Lifetime);
            }
            return traversal.WithContact(response.Peer);
        }

        /// <summary>Opens or refreshes the forwarding session over one transport and records the endpoint the Forwarder observed.</summary>
        /// <param name="forwarder">The Forwarder.</param>
        /// <param name="transport">The transport whose mapping the session keeps.</param>
        /// <param name="cancellationToken">The bounded session lifetime.</param>
        /// <returns>The Forwarder with its freshly authenticated contact.</returns>
        private async Task<DHTPeer> OpenForwardSessionAsync(DHTPeer forwarder, DHTTransport transport, CancellationToken cancellationToken)
        {
            var response = await _requester.RequestAssistantAsync(forwarder, Operation.Forward, transport, s_forwardSession, cancellationToken).ConfigureAwait(false);
            using var body = response.Body;
            using var reader = new Wire(body.Bytes);
            _contact.RecordObservation(response.Peer, response.Endpoint.Address, transport, ForwardMessage.ReadSessionResponse(reader));
            return forwarder.WithContact(response.Peer);
        }

        /// <summary>Maintains bounded registration leases and polls queued introductions.</summary>
        /// <param name="session">The Traversal node and supported transports owned by this loop.</param>
        /// <returns>Completion after node shutdown.</returns>
        private Task PollTraversalNodeAsync(AssistantSession session)
        {
            return MaintainAssistantSessionAsync(session, "Traversal lease refresh failed: ",
                (peer, transport, cancellationToken) => RegisterTraversalTransportAsync(peer, transport, true, cancellationToken));
        }

        /// <summary>Refreshes a session with an assistant on every poll interval and tracks whether its lease is live.</summary>
        /// <param name="session">The session owned by this loop.</param>
        /// <param name="failureMessage">The log context of a failed refresh.</param>
        /// <param name="refresh">Refreshes the session over one transport and returns the assistant with its fresh contact.</param>
        /// <returns>Completion after node shutdown.</returns>
        private async Task MaintainAssistantSessionAsync(AssistantSession session, string failureMessage,
            Func<DHTPeer, DHTTransport, CancellationToken, Task<DHTPeer>> refresh)
        {
            try
            {
                while (!_context.Lifetime.IsCancellationRequested)
                {
                    await Task.Delay(_context.Options.NatPollInterval, _context.Lifetime).ConfigureAwait(false);
                    for (var attempt = 0; attempt < 2; attempt++)
                    {
                        var transport = attempt == 0 ? _context.Options.PreferredTransport : NodeContext.OtherTransport(_context.Options.PreferredTransport);
                        DHTPeer peer;
                        lock (_context.Gate)
                        {
                            peer = session.Peer;
                        }
                        if (!_requester.SupportsAssistantTransport(peer, transport))
                        {
                            continue;
                        }
                        try
                        {
                            var refreshed = await refresh(peer, transport, _context.Lifetime).ConfigureAwait(false);
                            lock (_context.Gate)
                            {
                                if (refreshed.Sequence >= session.Peer.Sequence)
                                {
                                    session.Peer = refreshed;
                                }
                                session.LastSuccess = DateTimeOffset.UtcNow;
                            }
                        }
                        catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                        {
                            _context.Lifetime.ThrowIfCancellationRequested();
                            _context.Log(LogLevel.Debug, failureMessage, exception);
                        }
                    }
                    lock (_context.Gate)
                    {
                        // A lapsed or restored session adds or removes this assistant from the local contact's hints.
                        var live = session.LastSuccess + _context.Options.NatRegistrationLifetime > DateTimeOffset.UtcNow;
                        if (live != session.Live)
                        {
                            session.Live = live;
                            _contact.RefreshLocalContactLocked();
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (_context.Lifetime.IsCancellationRequested)
            {
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Warning, "Assistant session loop stopped: ", exception);
            }
        }
    }
}
