using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork
{
    public sealed partial class MajDHTNode
    {
        /// <summary>The immutable empty-poll arguments reused by every registration refresh.</summary>
        private static readonly byte[] s_traversalRegistration = new byte[] { (byte)TraversalAction.Register };
        /// <summary>The authenticated, short-lived introduction tickets.</summary>
        private readonly Dictionary<string, PunchSession> _punchSessions = new Dictionary<string, PunchSession>();

        /// <summary>Registers the node's bound TCP and UDP endpoints with a Traversal node and maintains the leases until shutdown.</summary>
        /// <param name="traversal">A Traversal node at the endpoints observed for it.</param>
        /// <param name="cancellationToken">Cancels initial registration; successful registrations subsequently follow the node lifetime.</param>
        /// <returns>Completion after at least one common transport has registered.</returns>
        /// <exception cref="ArgumentException">The peer cannot coordinate traversal or has no observed endpoint.</exception>
        /// <exception cref="InvalidOperationException">The node is not running or traversal is disabled.</exception>
        /// <exception cref="IOException">No common transport could register or the Traversal node limit was reached.</exception>
        /// <exception cref="OperationCanceledException">Registration was cancelled.</exception>
        public async Task RegisterTraversalAsync(DHTPeer traversal, CancellationToken cancellationToken = default)
        {
            ValidateAssistant(traversal, DHTCapabilities.Traversal);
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
                if (!SupportsAssistantTransport(traversal, transport))
                {
                    continue;
                }
                try
                {
                    traversal = await RegisterTraversalTransportAsync(traversal, transport, cancellation.Token).ConfigureAwait(false);
                    registrations++;
                }
                catch (Exception exception) when (IsPeerFailure(exception))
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
                RefreshLocalContactLocked();
            }
            _context.Log(LogLevel.Information, "Traversal registration established.");
            TriggerReachabilityCheck();
        }

        /// <summary>Asks a Traversal node to introduce two registered peers, probes simultaneously, and retains an authenticated direct route.</summary>
        /// <param name="peer">The final peer, which must also have registered with the Traversal node.</param>
        /// <param name="traversal">The common Traversal node.</param>
        /// <param name="transport">The TCP or UDP transport to punch.</param>
        /// <param name="cancellationToken">Cancels negotiation and the local probe.</param>
        /// <returns>True when a direct probe or incoming peer probe was authenticated; otherwise false when negotiation or probing timed out.</returns>
        /// <exception cref="ArgumentException">The peer, Traversal node or transport is invalid.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="OperationCanceledException">The caller or node lifetime was cancelled.</exception>
        public async Task<bool> TryPunchAsync(DHTPeer peer, DHTPeer traversal, DHTTransport transport, CancellationToken cancellationToken = default)
        {
            if (peer == null)
            {
                throw new ArgumentNullException(nameof(peer));
            }
            ValidateAssistant(traversal, DHTCapabilities.Traversal);
            if (peer.IsExpired || peer.NodeId == NodeId || peer.NodeId == traversal.NodeId)
            {
                throw new ArgumentException("An unexpired distinct remote peer is required.", nameof(peer));
            }
            if (transport != DHTTransport.Tcp && transport != DHTTransport.Udp)
            {
                throw new ArgumentException("A TCP or UDP transport is required.", nameof(transport));
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            if (!_context.Options.EnableNatTraversal || !MaySupportTransport(peer, transport) || !SupportsAssistantTransport(traversal, transport))
            {
                return false;
            }
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation.Token);
            timeout.CancelAfter(_context.Options.NatTraversalTimeout);
            try
            {
                await RegisterTraversalAsync(traversal, timeout.Token).ConfigureAwait(false);
                // Refresh this exact mapping before asking the Traversal node to distribute it.
                await RegisterTraversalTransportAsync(traversal, transport, timeout.Token).ConfigureAwait(false);
                using var body = new Wire();
                TraversalMessage.WriteIntroduceRequest(body, peer.NodeId);
                var response = await RequestAssistantAsync(traversal, Operation.Traversal, transport, body.WrittenMemory, timeout.Token).ConfigureAwait(false);
                using var introduction = response.Body;
                using var reader = new Wire(introduction.Bytes);
                var invitation = ToPunchInvitation(TraversalMessage.ReadIntroduceResponse(reader), transport);
                if (invitation.Peer.NodeId != peer.NodeId)
                {
                    throw new InvalidDataException("The traversal target was substituted.");
                }
                var session = StartPunchSession(invitation, timeout.Token);
                var succeeded = await session.Work.ConfigureAwait(false);
                cancellation.Token.ThrowIfCancellationRequested();
                return succeeded;
            }
            catch (OperationCanceledException)
            {
                cancellation.Token.ThrowIfCancellationRequested();
                _context.Log(LogLevel.Debug, "Direct NAT traversal timed out.");
                return false;
            }
            catch (Exception exception) when (IsPeerFailure(exception))
            {
                cancellation.Token.ThrowIfCancellationRequested();
                _context.Log(LogLevel.Debug, "Direct NAT traversal failed: ", exception);
                return false;
            }
        }

        /// <summary>Validates a Traversal node or Forwarder before this node asks it for assistance.</summary>
        /// <param name="assistant">The assisting peer.</param>
        /// <param name="capability">The capability the assistant must advertise.</param>
        /// <exception cref="ArgumentException">The peer is absent, expired, local, lacks the capability or has no observed endpoint.</exception>
        private void ValidateAssistant(DHTPeer assistant, DHTCapabilities capability)
        {
            if (assistant == null || !IsUsableAssistant(assistant, capability))
            {
                throw new ArgumentException("An unexpired remote " + capability + " node with an observed endpoint is required.", nameof(assistant));
            }
        }

        /// <summary>Checks whether a peer can assist this node with one capability.</summary>
        /// <param name="assistant">The assisting peer.</param>
        /// <param name="capability">The capability the assistant must advertise.</param>
        /// <returns>Whether the peer is unexpired, remote, advertises the capability and has an observed endpoint.</returns>
        private bool IsUsableAssistant(DHTPeer assistant, DHTCapabilities capability)
        {
            var isLiveRemote = !assistant.IsExpired && assistant.NodeId != NodeId;
            var hasCapability = (assistant.Capabilities & capability) != 0;
            return isLiveRemote && hasCapability && assistant.Endpoints.Count != 0;
        }

        /// <summary>Checks whether an assistant was observed at an endpoint that a local listener of the same family can reach.</summary>
        /// <param name="assistant">The assisting peer.</param>
        /// <param name="transport">The transport to check.</param>
        /// <returns>Whether both ends support the transport in a common address family.</returns>
        private bool SupportsAssistantTransport(DHTPeer assistant, DHTTransport transport)
        {
            return AssistantEndpoint(assistant, transport) != null;
        }

        /// <summary>Selects an assistant's observed endpoint whose address family has a local listener for the transport.</summary>
        /// <param name="assistant">The assisting peer.</param>
        /// <param name="transport">The transport to use.</param>
        /// <returns>The remote endpoint, or null when no common address family exists.</returns>
        private IPEndPoint? AssistantEndpoint(DHTPeer assistant, DHTTransport transport)
        {
            for (var index = assistant.Endpoints.Count - 1; index >= 0; index--)
            {
                var endpoint = assistant.Endpoints[index];
                var port = endpoint.Port(transport);
                if (port != 0 && _transport.PortFor(transport, endpoint.NetworkAddress.AddressFamily) != 0)
                {
                    return new IPEndPoint(endpoint.NetworkAddress, port);
                }
            }
            return null;
        }

        /// <summary>Checks whether this node listens on a transport in any address family.</summary>
        /// <param name="transport">The transport.</param>
        /// <returns>Whether a listener exists.</returns>
        private bool HasListener(DHTTransport transport)
        {
            foreach (var address in _context.Options.ListenAddresses)
            {
                if (_transport.PortFor(transport, address.AddressFamily) != 0)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Checks whether a punch target may listen on a transport; a peer without observed endpoints leaves the decision to the Traversal node.</summary>
        /// <param name="peer">The punch target.</param>
        /// <param name="transport">The transport to check.</param>
        /// <returns>Whether this node listens on the transport and the target does not rule it out.</returns>
        private bool MaySupportTransport(DHTPeer peer, DHTTransport transport)
        {
            if (!HasListener(transport))
            {
                return false;
            }
            if (peer.Endpoints.Count == 0)
            {
                return true;
            }
            foreach (var endpoint in peer.Endpoints)
            {
                if (endpoint.Port(transport) != 0)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Performs a pinned, authenticated RPC to an assistant without forwarding or recursive traversal.</summary>
        /// <param name="assistant">The Traversal node or Forwarder.</param>
        /// <param name="operation">The Traversal or Forward operation.</param>
        /// <param name="transport">The mapping being observed.</param>
        /// <param name="body">The operation arguments.</param>
        /// <param name="cancellationToken">The operation lifetime.</param>
        /// <returns>
        /// The refreshed assistant contact, the decoded response body, which the caller releases by disposing it, and the assistant
        /// endpoint that was used.
        /// </returns>
        /// <exception cref="IOException">No common address family exists or the assistant rejected the request.</exception>
        private async Task<(DHTContact Peer, OwnedMemory Body, IPEndPoint Endpoint)> RequestAssistantAsync(DHTPeer assistant, Operation operation,
            DHTTransport transport, ReadOnlyMemory<byte> body, CancellationToken cancellationToken)
        {
            if (assistant.IsExpired)
            {
                throw new IOException("The assistant contact has expired.");
            }
            var endpoint = AssistantEndpoint(assistant, transport) ?? throw new IOException("The assistant has no endpoint in a listened address family.");
            var packet = new Packet(LocalContact, Crypto.Random(16), (byte)operation, body);
            var result = await ExchangeCountedAsync(assistant, transport, endpoint, packet.Seal(_context.Identity, assistant.Contact), cancellationToken).ConfigureAwait(false);
            var response = AuthenticateResponse(result, assistant.Contact, packet);
            try
            {
                ObservePeer(response.Packet.Sender, DHTEndpoint.Observed(transport, endpoint));
            }
            catch
            {
                response.Dispose();
                throw;
            }
            return (response.Packet.Sender, TakeResponseBody(response), endpoint);
        }

        /// <summary>Refreshes an observed mapping, records it for the external-address vote and starts a queued introduction.</summary>
        /// <param name="traversal">The Traversal node.</param>
        /// <param name="transport">The mapping to register.</param>
        /// <param name="cancellationToken">The bounded registration lifetime.</param>
        /// <returns>The Traversal node with its freshly authenticated contact.</returns>
        private async Task<DHTPeer> RegisterTraversalTransportAsync(DHTPeer traversal, DHTTransport transport, CancellationToken cancellationToken)
        {
            var response = await RequestAssistantAsync(traversal, Operation.Traversal, transport, s_traversalRegistration, cancellationToken).ConfigureAwait(false);
            using var body = response.Body;
            using var reader = new Wire(body.Bytes);
            var poll = TraversalMessage.ReadPollResponse(reader);
            RecordObservation(response.Peer, response.Endpoint.Address, transport, poll.Observed);
            PunchInvitation? invitation = poll.Introduction.HasValue ? ToPunchInvitation(poll.Introduction.Value, transport) : null;
            if (invitation.HasValue)
            {
                StartPunchSession(invitation.Value, _context.Lifetime);
            }
            return traversal.WithContact(response.Peer);
        }

        /// <summary>Maintains bounded registration leases and polls queued introductions.</summary>
        /// <param name="session">The Traversal node and supported transports owned by this loop.</param>
        /// <returns>Completion after node shutdown.</returns>
        private Task PollTraversalNodeAsync(AssistantSession session)
        {
            return MaintainAssistantSessionAsync(session, "Traversal lease refresh failed: ", RegisterTraversalTransportAsync);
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
                        if (!SupportsAssistantTransport(peer, transport))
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
                        catch (Exception exception) when (IsPeerFailure(exception))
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
                            RefreshLocalContactLocked();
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

        /// <summary>Executes an authenticated traversal action using the actual transport source.</summary>
        /// <param name="packet">The authenticated requester.</param>
        /// <param name="request">The operation arguments.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The socket's validated remote endpoint.</param>
        /// <param name="response">The encoder receiving the action result.</param>
        /// <param name="cancellationToken">The handler lifetime.</param>
        /// <returns>Completion after the action result was written.</returns>
        /// <exception cref="IOException">This node is not a Traversal node, a mapping or helper is absent, or a quota was reached.</exception>
        /// <exception cref="InvalidDataException">The request is invalid.</exception>
        private async Task DispatchTraversalAsync(Packet packet, Wire request, DHTTransport transport, IPEndPoint source, Wire response,
            CancellationToken cancellationToken)
        {
            if ((_context.Options.Capabilities & DHTCapabilities.Traversal) == 0)
            {
                throw new IOException("Traversal assistance requires the Traversal capability.");
            }
            var action = TraversalMessage.ReadAction(request);
            switch (action)
            {
                case TraversalAction.DialBack:
                    await DispatchDialBackAsync(packet, request, transport, source, response, cancellationToken).ConfigureAwait(false);
                    return;
                case TraversalAction.DialBackAssist:
                    DispatchDialBackAssist(packet, request);
                    return;
                default:
                    DispatchTraversal(packet, request, action, transport, source, response);
                    return;
            }
        }

        /// <summary>Executes authenticated registration or introduction using the actual transport source.</summary>
        /// <param name="packet">The authenticated requester.</param>
        /// <param name="request">The operation arguments after the action byte.</param>
        /// <param name="action">Register to refresh and poll, or Introduce to request an introduction.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The socket's validated remote endpoint.</param>
        /// <param name="response">The encoder receiving the observed mapping or peer introduction.</param>
        /// <exception cref="IOException">A mapping is absent, or a quota was reached.</exception>
        /// <exception cref="InvalidDataException">The request is invalid.</exception>
        private void DispatchTraversal(Packet packet, Wire request, TraversalAction action, DHTTransport transport, IPEndPoint source, Wire response)
        {
            var targetId = string.Empty;
            if (action == TraversalAction.Introduce)
            {
                targetId = TraversalMessage.ReadIntroduceRequest(request);
            }
            else
            {
                TraversalMessage.ReadRegisterRequest(request);
            }
            if (targetId == packet.Sender.NodeId)
            {
                throw new InvalidDataException("Invalid traversal target.");
            }
            lock (_context.Gate)
            {
                PruneAssistanceStateLocked();
                var now = DateTimeOffset.UtcNow;
                var sender = _hosted.RegisterTraversalLocked(packet.Sender, transport, source, action == TraversalAction.Register);
                var expiry = sender.Bindings[transport].ExpiresAt;
                if (action == TraversalAction.Register)
                {
                    var inbox = sender.Inbox(transport);
                    while (inbox.Count != 0 && inbox.Peek().ExpiresAt <= now)
                    {
                        inbox.Dequeue();
                    }
                    TraversalIntroduction? pending = inbox.Count == 0 ? null : ToIntroduction(inbox.Dequeue());
                    TraversalMessage.WritePollResponse(response, source, pending);
                }
                else
                {
                    var target = _hosted.FindTraversalLocked(targetId);
                    if (target == null || !target.Bindings.TryGetValue(transport, out var binding) || binding.ExpiresAt <= now)
                    {
                        throw new IOException("The target has no live registration for this transport.");
                    }
                    var inbox = target.Inbox(transport);
                    while (inbox.Count != 0 && inbox.Peek().ExpiresAt <= now)
                    {
                        inbox.Dequeue();
                    }
                    if (inbox.Count >= _context.Options.MaxConcurrentRequests)
                    {
                        throw new IOException("The target introduction queue is full.");
                    }
                    var token = Crypto.Random(16);
                    var ticketExpiry = now + _context.Options.NatTraversalTimeout;
                    if (ticketExpiry > expiry)
                    {
                        ticketExpiry = expiry;
                    }
                    if (ticketExpiry > binding.ExpiresAt)
                    {
                        ticketExpiry = binding.ExpiresAt;
                    }
                    inbox.Enqueue(new PunchInvitation(packet.Sender, transport, NetworkScope.CopyEndpoint(source), token, ticketExpiry));
                    TraversalMessage.WriteIntroduction(response, new TraversalIntroduction(target.Peer, binding.Endpoint, token, ticketExpiry));
                }
            }
        }

        /// <summary>Validates an introduced peer's probe and records its direct source endpoint; the response body stays empty.</summary>
        /// <param name="packet">The authenticated direct probe.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The socket's observed remote endpoint.</param>
        /// <exception cref="InvalidDataException">The ticket, identity, transport or source endpoint does not match.</exception>
        private void DispatchPunch(Packet packet, DHTTransport transport, IPEndPoint source)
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

        /// <summary>Starts or coalesces a bounded introduction while retaining its work for shutdown.</summary>
        /// <param name="invitation">The authenticated ticket.</param>
        /// <param name="cancellationToken">The initiating caller or node lifetime.</param>
        /// <returns>The shared probe state.</returns>
        /// <exception cref="IOException">The local introduction limit was reached.</exception>
        private PunchSession StartPunchSession(PunchInvitation invitation, CancellationToken cancellationToken)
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
                    var request = new Packet(LocalContact, Crypto.Random(16), (byte)Operation.Punch, invitation.Token);
                    try
                    {
                        var encoded = await _transport.PunchAsync(invitation.Transport, invitation.Endpoint,
                            request.Seal(_context.Identity, invitation.Peer), timeout.Token).ConfigureAwait(false);
                        using var response = AuthenticateResponse(encoded, invitation.Peer, request);
                        ResponseStatus.ReadResult(response.Packet.Body);
                        lock (_context.Gate)
                        {
                            _routes.RememberDirectRouteLocked(invitation.Peer, invitation.Transport, invitation.Endpoint);
                            session.Success.TrySetResult(true);
                        }
                        _context.Log(LogLevel.Information, "Authenticated direct NAT path established.");
                        return true;
                    }
                    catch (Exception exception) when (IsPeerFailure(exception))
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

        /// <summary>Uses an authenticated punched route or a hosted registration or session before trying the peer's observed endpoints.</summary>
        /// <param name="peer">The final peer at its observed endpoints.</param>
        /// <param name="envelope">The sealed request.</param>
        /// <param name="cancellationToken">The request lifetime.</param>
        /// <returns>
        /// The encrypted direct response and, when it arrived over one of the peer's observed endpoints, that endpoint.
        /// </returns>
        /// <exception cref="IOException">The contact expired or no route answered.</exception>
        /// <exception cref="OperationCanceledException">The request or node lifetime was cancelled.</exception>
        private async Task<DirectExchange> ExchangeDirectAsync(DHTPeer peer, ReadOnlyMemory<byte> envelope, CancellationToken cancellationToken)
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
                    var response = await ExchangeCountedAsync(peer, transport, route.Endpoint, envelope, cancellationToken).ConfigureAwait(false);
                    // The exchange refreshed the NAT state along the route, so the keepalive need not ping it for a while.
                    punched?.MarkActive();
                    return new DirectExchange(response, null);
                }
                catch (Exception exception) when (IsPeerFailure(exception))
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
            foreach (var route in SelectDirectRoutes(peer))
            {
                try
                {
                    var response = await ExchangeCountedAsync(peer, route.Transport, route.NetworkEndpoint, envelope, cancellationToken)
                        .ConfigureAwait(false);
                    return new DirectExchange(response, DHTEndpoint.Observed(route.Transport, route.NetworkEndpoint));
                }
                catch (Exception exception) when (IsPeerFailure(exception) || exception is OperationCanceledException
                    || exception is ObjectDisposedException)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _context.Lifetime.ThrowIfCancellationRequested();
                    last = exception;
                }
            }
            throw new IOException("No selected direct route responded.", last);
        }

        /// <summary>The response of a direct exchange and the observed endpoint it proved, if any.</summary>
        private readonly struct DirectExchange
        {
            /// <summary>Gets the encrypted response in its received frame, which the consumer releases.</summary>
            internal OwnedMemory Response { get; }
            /// <summary>Gets the observed endpoint that answered, or null for punched routes and hosted bindings.</summary>
            internal DHTEndpoint? Observed { get; }

            /// <summary>Creates a direct exchange result.</summary>
            /// <param name="response">The encrypted response in its received frame.</param>
            /// <param name="observed">The observed endpoint that answered, or null.</param>
            internal DirectExchange(OwnedMemory response, DHTEndpoint? observed)
            {
                Response = response;
                Observed = observed;
            }
        }

        /// <summary>Reclaims expired hosted bindings, introduction tickets and direct routes.</summary>
        /// <remarks>The caller must hold the state lock.</remarks>
        private void PruneAssistanceStateLocked()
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

        /// <summary>
        /// Waits for every retained session loop, probe, route keepalive, reachability check and contact announcement after
        /// lifetime cancellation.
        /// </summary>
        /// <returns>Completion after all background assistance work has drained.</returns>
        private Task DrainAssistanceAsync()
        {
            lock (_context.Gate)
            {
                var work = ReachabilityWorkLocked();
                work.Add(_routeKeepAlive);
                foreach (var session in _sessions.SessionsLocked())
                {
                    work.Add(session.Work);
                }
                foreach (var session in _punchSessions.Values)
                {
                    work.Add(session.Work);
                }
                return Task.WhenAll(work);
            }
        }

        /// <summary>Converts a queued introduction into its wire form.</summary>
        /// <param name="invitation">The queued introduction.</param>
        /// <returns>The introduction as the requester reads it.</returns>
        private static TraversalIntroduction ToIntroduction(PunchInvitation invitation)
        {
            return new TraversalIntroduction(invitation.Peer, invitation.Endpoint, invitation.Token, invitation.ExpiresAt);
        }

        /// <summary>Validates an introduction from an authenticated Traversal node against this node's identity, listeners and policies.</summary>
        /// <param name="introduction">The decoded introduction.</param>
        /// <param name="transport">The transport observed by this registration.</param>
        /// <returns>An owned ticket and verified peer contact.</returns>
        /// <exception cref="InvalidDataException">The ticket is expired, local, below the required work, or uses another address family.</exception>
        private PunchInvitation ToPunchInvitation(TraversalIntroduction introduction, DHTTransport transport)
        {
            var peer = introduction.Peer;
            var expiresAt = introduction.ExpiresAt;
            var isAcceptedPeer = peer.NodeId != NodeId && _context.HasRequiredWork(peer);
            var isReachableFamily = isAcceptedPeer && _transport.PortFor(transport, introduction.Endpoint.AddressFamily) != 0;
            var hasValidLifetime = expiresAt > DateTimeOffset.UtcNow && expiresAt <= DateTimeOffset.UtcNow.AddMinutes(2)
                && expiresAt <= peer.ExpiresAt;
            if (!isReachableFamily || !hasValidLifetime)
            {
                throw new InvalidDataException("Invalid or expired traversal introduction.");
            }
            return new PunchInvitation(peer, transport, introduction.Endpoint, introduction.Ticket.ToArray(), expiresAt);
        }

        /// <summary>Owns one cancellable probe and its incoming success signal.</summary>
        private sealed class PunchSession
        {
            /// <summary>Gets the authenticated introduction.</summary>
            internal PunchInvitation Invitation { get; }
            /// <summary>Gets the signal set only by an authenticated matching direct probe.</summary>
            internal TaskCompletionSource<bool> Success { get; } = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            /// <summary>Gets or sets the retained probe task.</summary>
            internal Task<bool> Work { get; set; } = Task.FromResult(false);

            /// <summary>Creates a pending direct probe.</summary>
            /// <param name="invitation">The authenticated ticket.</param>
            internal PunchSession(PunchInvitation invitation)
            {
                Invitation = invitation;
            }
        }
    }
}
