using System;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Coordinates traversal for registered peers: observed mappings, introductions and dial-backs.</summary>
    internal sealed class TraversalService
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The registrations and forwarding sessions other nodes hold with this node.</summary>
        private readonly HostedRegistry _hosted;
        /// <summary>The active direct introductions.</summary>
        private readonly PunchSessions _punches;
        /// <summary>The dial-backs arranged and sent for other nodes.</summary>
        private readonly DialBackService _dialBackService;
        /// <summary>The dial-back checks of this node's public reachability.</summary>
        private readonly ReachabilityChecker _reachability;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="hosted">The registrations and forwarding sessions other nodes hold with this node.</param>
        /// <param name="punches">The active direct introductions.</param>
        /// <param name="dialBackService">The dial-backs arranged and sent for other nodes.</param>
        /// <param name="reachability">The dial-back checks of this node's public reachability.</param>
        internal TraversalService(NodeContext context, HostedRegistry hosted, PunchSessions punches,
            DialBackService dialBackService, ReachabilityChecker reachability)
        {
            _context = context;
            _hosted = hosted;
            _punches = punches;
            _dialBackService = dialBackService;
            _reachability = reachability;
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
        internal async Task DispatchTraversalAsync(Packet packet, Wire request, DHTTransport transport, IPEndPoint source, Wire response,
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
                    await _dialBackService.DispatchDialBackAsync(packet, request, transport, source, response, cancellationToken).ConfigureAwait(false);
                    return;
                case TraversalAction.DialBackAssist:
                    _dialBackService.DispatchDialBackAssist(packet, request);
                    return;
                default:
                    DispatchTraversal(packet, request, action, transport, source, response);
                    return;
            }
        }

        /// <summary>Accepts an introduced peer's probe for one of this node's introductions.</summary>
        /// <param name="packet">The authenticated direct probe.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The socket's observed remote endpoint.</param>
        /// <exception cref="InvalidDataException">The probe does not match an active introduction.</exception>
        internal void DispatchPunch(Packet packet, DHTTransport transport, IPEndPoint source)
        {
            _punches.DispatchPunch(packet, transport, source);
        }

        /// <summary>Accepts a helper's probe for one of this node's dial-backs.</summary>
        /// <param name="packet">The authenticated probe.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <exception cref="InvalidDataException">The probe does not match a pending dial-back.</exception>
        internal void DispatchProbe(Packet packet, DHTTransport transport)
        {
            _reachability.DispatchProbe(packet, transport);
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
                _punches.PruneAssistanceStateLocked();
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

        /// <summary>Converts a queued introduction into its wire form.</summary>
        /// <param name="invitation">The queued introduction.</param>
        /// <returns>The introduction as the requester reads it.</returns>
        private static TraversalIntroduction ToIntroduction(PunchInvitation invitation)
        {
            return new TraversalIntroduction(invitation.Peer, invitation.Endpoint, invitation.Token, invitation.ExpiresAt);
        }
    }
}
