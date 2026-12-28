using System;
using System.IO;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Introduces registered peers to each other at the endpoints this node observed for them.</summary>
    internal sealed class TraversalService
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The registrations other nodes hold with this node.</summary>
        private readonly HostedRegistry _hosted;
        /// <summary>The active direct introductions.</summary>
        private readonly PunchSessions _punches;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="hosted">The registrations other nodes hold with this node.</param>
        /// <param name="punches">The active direct introductions.</param>
        internal TraversalService(NodeContext context, HostedRegistry hosted, PunchSessions punches)
        {
            _context = context;
            _hosted = hosted;
            _punches = punches;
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

        /// <summary>Executes authenticated registration or introduction using the actual transport source.</summary>
        /// <param name="packet">The authenticated requester.</param>
        /// <param name="request">The operation arguments: Register to refresh and poll, or Introduce to request an introduction.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The socket's validated remote endpoint.</param>
        /// <param name="response">The encoder receiving the introduction, if there is one.</param>
        /// <exception cref="IOException">A mapping is absent, or a quota was reached.</exception>
        /// <exception cref="InvalidDataException">The request is invalid.</exception>
        internal void DispatchTraversal(Packet packet, Wire request, DHTTransport transport, IPEndPoint source, Wire response)
        {
            var action = TraversalMessage.ReadAction(request);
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
                    TraversalMessage.WritePollResponse(response, pending);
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
