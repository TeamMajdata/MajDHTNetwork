using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Runs the bounded, short-lived introductions that punch direct routes to peers.</summary>
    internal sealed class PunchSessions
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The owned socket listeners and exchange implementation.</summary>
        private readonly SocketTransport _transport;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The authenticated exchange with one peer endpoint.</summary>
        private readonly PeerExchange _exchange;
        /// <summary>The registrations and forwarding sessions other nodes hold with this node.</summary>
        private readonly HostedRegistry _hosted;
        /// <summary>The authenticated punched routes.</summary>
        private readonly DirectRouteTable _routes;
        /// <summary>The authenticated, short-lived introduction tickets.</summary>
        private readonly Dictionary<string, PunchSession> _punchSessions = new Dictionary<string, PunchSession>();

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="hosted">The registrations and forwarding sessions other nodes hold with this node.</param>
        /// <param name="routes">The authenticated punched routes.</param>
        internal PunchSessions(PeerLink link, HostedRegistry hosted, DirectRouteTable routes)
        {
            _context = link.Context;
            _transport = link.Transport;
            _contact = link.Contact;
            _exchange = link.Exchange;
            _hosted = hosted;
            _routes = routes;
        }

        /// <summary>Validates an introduction from an authenticated Traversal node against this node's identity, listeners and policies.</summary>
        /// <param name="introduction">The decoded introduction.</param>
        /// <param name="transport">The transport observed by this registration.</param>
        /// <returns>An owned ticket and verified peer contact.</returns>
        /// <exception cref="InvalidDataException">The ticket is expired, local, below the required work, or uses another address family.</exception>
        internal PunchInvitation ToPunchInvitation(TraversalIntroduction introduction, DHTTransport transport)
        {
            var peer = introduction.Peer;
            var expiresAt = introduction.ExpiresAt;
            var isAcceptedPeer = peer.NodeId != _context.NodeId && _context.HasRequiredWork(peer);
            var isReachableFamily = isAcceptedPeer && _transport.PortFor(transport, introduction.Endpoint.AddressFamily) != 0;
            var hasValidLifetime = expiresAt > DateTimeOffset.UtcNow && expiresAt <= DateTimeOffset.UtcNow.AddMinutes(2)
                && expiresAt <= peer.ExpiresAt;
            if (!isReachableFamily || !hasValidLifetime)
            {
                throw new InvalidDataException("Invalid or expired traversal introduction.");
            }
            return new PunchInvitation(peer, transport, introduction.Endpoint, introduction.Ticket.ToArray(), expiresAt);
        }

        /// <summary>Starts or coalesces a bounded introduction while retaining its work for shutdown.</summary>
        /// <param name="invitation">The authenticated ticket.</param>
        /// <param name="cancellationToken">The initiating caller or node lifetime.</param>
        /// <returns>The shared probe state.</returns>
        /// <exception cref="IOException">The local introduction limit was reached.</exception>
        internal PunchSession StartPunchSession(PunchInvitation invitation, CancellationToken cancellationToken)
        {
            lock (_context.Gate)
            {
                _context.Lifetime.ThrowIfCancellationRequested();
                PruneAssistanceStateLocked();
                var id = Crypto.Hex(invitation.Token.Span);
                if (_punchSessions.TryGetValue(id, out var existing))
                {
                    if (existing.Invitation.Peer.NodeId != invitation.Peer.NodeId || existing.Invitation.Transport != invitation.Transport
                        || !existing.Invitation.Endpoint.Equals(invitation.Endpoint))
                    {
                        throw new InvalidDataException("An introduction ticket was reused for another peer or endpoint.");
                    }
                    return existing;
                }
                if (_punchSessions.Count >= _context.Options.MaxConcurrentRequests * 4)
                {
                    throw new IOException("The direct introduction limit was reached.");
                }
                var session = new PunchSession(invitation);
                _punchSessions.Add(id, session);
                session.Work = RunPunchSessionAsync(session, cancellationToken);
                return session;
            }
        }

        /// <summary>Validates an introduced peer's probe and records its direct source endpoint; the response body stays empty.</summary>
        /// <param name="packet">The authenticated direct probe.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The socket's observed remote endpoint.</param>
        /// <exception cref="InvalidDataException">The ticket, identity, transport or source endpoint does not match.</exception>
        internal void DispatchPunch(Packet packet, DHTTransport transport, IPEndPoint source)
        {
            var ticket = PunchMessage.ReadRequest(packet.Body);
            lock (_context.Gate)
            {
                var isKnownTicket = _punchSessions.TryGetValue(Crypto.Hex(ticket.Span), out var session);
                var isFromIntroducedPeer = isKnownTicket && session.Invitation.ExpiresAt > DateTimeOffset.UtcNow
                    && session.Invitation.Peer.NodeId == packet.Sender.NodeId;
                var isIntroducedRoute = isFromIntroducedPeer && session.Invitation.Transport == transport
                    && session.Invitation.Endpoint.Equals(source);
                if (!isIntroducedRoute)
                {
                    throw new InvalidDataException("The direct probe does not match an active introduction.");
                }
                _routes.RememberDirectRouteLocked(packet.Sender, transport, source);
                session.Success.TrySetResult(true);
            }
        }

        /// <summary>Reclaims expired hosted bindings, introduction tickets and direct routes.</summary>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void PruneAssistanceStateLocked()
        {
            var now = DateTimeOffset.UtcNow;
            _hosted.PruneLocked(now);
            var removed = new List<string>();
            foreach (var entry in _punchSessions)
            {
                if (entry.Value.Invitation.ExpiresAt <= now && entry.Value.Work.IsCompleted)
                {
                    removed.Add(entry.Key);
                }
            }
            foreach (var id in removed)
            {
                _punchSessions.Remove(id);
            }
            _routes.PruneLocked(now);
        }

        /// <summary>Lists the probe tasks for shutdown draining.</summary>
        /// <returns>A snapshot of the retained tasks.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal List<Task> WorkLocked()
        {
            var work = new List<Task>(_punchSessions.Count);
            foreach (var session in _punchSessions.Values)
            {
                work.Add(session.Work);
            }
            return work;
        }

        /// <summary>Sends authenticated probes while the other peer opens its matching mapping.</summary>
        /// <param name="session">The active ticket and completion signal.</param>
        /// <param name="cancellationToken">The initiating operation lifetime.</param>
        /// <returns>Whether either direction authenticated the introduced path.</returns>
        private async Task<bool> RunPunchSessionAsync(PunchSession session, CancellationToken cancellationToken)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _context.Lifetime);
            var remaining = session.Invitation.ExpiresAt - DateTimeOffset.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                return false;
            }
            timeout.CancelAfter(remaining < _context.Options.NatTraversalTimeout ? remaining : _context.Options.NatTraversalTimeout);
            try
            {
                while (!timeout.IsCancellationRequested)
                {
                    var invitation = session.Invitation;
                    var request = new Packet(_contact.LocalContact, Crypto.Random(16), (byte)Operation.Punch, invitation.Token);
                    try
                    {
                        var encoded = await _transport.PunchAsync(invitation.Transport, invitation.Endpoint,
                            request.Seal(_context.Identity, invitation.Peer), timeout.Token).ConfigureAwait(false);
                        using var response = _exchange.AuthenticateResponse(encoded, invitation.Peer, request);
                        ResponseStatus.ReadResult(response.Packet.Body);
                        lock (_context.Gate)
                        {
                            _routes.RememberDirectRouteLocked(invitation.Peer, invitation.Transport, invitation.Endpoint);
                            session.Success.TrySetResult(true);
                        }
                        _context.Log(LogLevel.Information, "Authenticated direct NAT path established.");
                        return true;
                    }
                    catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                    {
                        timeout.Token.ThrowIfCancellationRequested();
                        // A ticket can arrive at the other peer slightly later; a retry needs a fresh replay identifier.
                        if (session.Success.Task.IsCompletedSuccessfully)
                        {
                            return true;
                        }
                        await Task.Delay(50, timeout.Token).ConfigureAwait(false);
                    }
                }
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested)
            {
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Warning, "Direct NAT probe stopped: ", exception);
            }
            return session.Success.Task.IsCompletedSuccessfully;
        }
    }
}
