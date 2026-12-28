using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Registers this node with Traversal nodes and keeps those sessions alive until shutdown.</summary>
    internal sealed class AssistantClient
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed local contact.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The sessions this node keeps with Traversal nodes.</summary>
        private readonly AssistantSessionTable _sessions;
        /// <summary>The pinned requests to Traversal nodes.</summary>
        private readonly AssistantRequester _requester;
        /// <summary>The active direct introductions.</summary>
        private readonly PunchSessions _punches;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The live sessions that maintenance keeps, so that one Traversal node may leave without isolating this node.</summary>
        internal const int WantedSessions = 2;
        /// <summary>The most routed nodes asked in one maintenance pass.</summary>
        private const int MaxReplacementAttempts = 8;
        /// <summary>The immutable empty-poll arguments reused by every registration refresh.</summary>
        private static readonly byte[] s_traversalRegistration = new byte[] { (byte)TraversalAction.Register };

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="sessions">The sessions this node keeps with Traversal nodes.</param>
        /// <param name="requester">The pinned requests to Traversal nodes.</param>
        /// <param name="punches">The active direct introductions.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        internal AssistantClient(PeerLink link, AssistantSessionTable sessions, AssistantRequester requester,
            PunchSessions punches, PeerDirectory peers)
        {
            _context = link.Context;
            _contact = link.Contact;
            _sessions = sessions;
            _requester = requester;
            _punches = punches;
            _peers = peers;
        }

        /// <inheritdoc cref="MajDHTNode.RegisterTraversalAsync(DHTPeer, CancellationToken)" />
        internal async Task RegisterTraversalAsync(DHTPeer traversal, CancellationToken cancellationToken)
        {
            _requester.ValidateAssistant(traversal);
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
                    traversal = await RegisterTraversalTransportAsync(traversal, transport, cancellation.Token).ConfigureAwait(false);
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
        }

        /// <summary>
        /// Registers with a bootstrap node while the Traversal node limit leaves room, logging rather than failing on errors.
        /// </summary>
        /// <param name="bootstrap">The authenticated bootstrap peer.</param>
        /// <param name="cancellationToken">Cancels registration.</param>
        /// <returns>Completion after the registration attempt.</returns>
        /// <exception cref="OperationCanceledException">Registration was cancelled.</exception>
        internal async Task RegisterBootstrapAssistantAsync(DHTPeer bootstrap, CancellationToken cancellationToken)
        {
            if (_sessions.HasTraversalRoom())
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
        }

        /// <summary>
        /// Registers with randomly chosen routed nodes, all of which answered this node directly before, until enough sessions
        /// are live again.
        /// </summary>
        /// <param name="cancellationToken">Cancels the registrations.</param>
        /// <returns>Completion after the attempts.</returns>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        internal async Task ReplaceLapsedSessionsAsync(CancellationToken cancellationToken)
        {
            int missing;
            lock (_context.Gate)
            {
                missing = _sessions.PrepareReplacementsLocked(WantedSessions);
            }
            if (missing == 0)
            {
                return;
            }
            // A random choice keeps identities minted near this node from capturing its introductions.
            var candidates = _peers.RoutedPeers(_context.NodeId, 256);
            Crypto.Shuffle(candidates);
            var attempts = 0;
            foreach (var candidate in candidates)
            {
                if (missing == 0 || attempts == MaxReplacementAttempts)
                {
                    return;
                }
                if (candidate.Endpoints.Count == 0 || IsRegisteredWith(candidate.NodeId))
                {
                    continue;
                }
                attempts++;
                try
                {
                    await RegisterTraversalAsync(candidate, cancellationToken).ConfigureAwait(false);
                    missing--;
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _context.Log(LogLevel.Debug, "A routed node did not accept a registration: ", exception);
                }
            }
        }

        /// <summary>Checks whether this node keeps a session with a node, live or not.</summary>
        /// <param name="nodeId">The node identifier.</param>
        /// <returns>Whether a session exists.</returns>
        private bool IsRegisteredWith(string nodeId)
        {
            lock (_context.Gate)
            {
                return _sessions.FindLocked(nodeId) != null;
            }
        }

        /// <summary>Registers or refreshes an observed mapping with a Traversal node and starts a queued introduction.</summary>
        /// <param name="traversal">The Traversal node.</param>
        /// <param name="transport">The mapping to register.</param>
        /// <param name="cancellationToken">The bounded registration lifetime.</param>
        /// <returns>The Traversal node with its freshly authenticated contact.</returns>
        internal async Task<DHTPeer> RegisterTraversalTransportAsync(DHTPeer traversal, DHTTransport transport, CancellationToken cancellationToken)
        {
            var response = await _requester.RequestAssistantAsync(traversal, transport, s_traversalRegistration, cancellationToken).ConfigureAwait(false);
            using var body = response.Body;
            using var reader = new Wire(body.Bytes);
            var introduction = TraversalMessage.ReadPollResponse(reader);
            if (introduction.HasValue)
            {
                _punches.StartPunchSession(_punches.ToPunchInvitation(introduction.Value, transport), _context.Lifetime);
            }
            return traversal.WithContact(response.Peer);
        }

        /// <summary>
        /// Refreshes the registration with a Traversal node and polls queued introductions on every poll interval, and tracks
        /// whether the lease is live.
        /// </summary>
        /// <param name="session">The Traversal node and supported transports owned by this loop.</param>
        /// <returns>Completion after node shutdown or once another Traversal node took the place of the session.</returns>
        private async Task PollTraversalNodeAsync(AssistantSession session)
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
                            var refreshed = await RegisterTraversalTransportAsync(peer, transport, _context.Lifetime).ConfigureAwait(false);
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
                            _context.Log(LogLevel.Debug, "Traversal lease refresh failed: ", exception);
                        }
                    }
                    lock (_context.Gate)
                    {
                        // A lapsed or restored session adds or removes this Traversal node from the local contact's hints.
                        if (session.IsRetired)
                        {
                            return;
                        }
                        var live = session.IsLiveAt(DateTimeOffset.UtcNow, _context.Options.NatRegistrationLifetime);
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
                _context.Log(LogLevel.Warning, "Traversal session loop stopped: ", exception);
            }
        }
    }
}
