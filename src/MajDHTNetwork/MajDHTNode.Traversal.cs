using System;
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
        /// <summary>Registers the node's bound TCP and UDP endpoints with a Traversal node and maintains the leases until shutdown.</summary>
        /// <param name="traversal">A Traversal node at the endpoints observed for it.</param>
        /// <param name="cancellationToken">Cancels initial registration; successful registrations subsequently follow the node lifetime.</param>
        /// <returns>Completion after at least one common transport has registered.</returns>
        /// <exception cref="ArgumentException">The peer cannot coordinate traversal or has no observed endpoint.</exception>
        /// <exception cref="InvalidOperationException">The node is not running or traversal is disabled.</exception>
        /// <exception cref="IOException">No common transport could register or the Traversal node limit was reached.</exception>
        /// <exception cref="OperationCanceledException">Registration was cancelled.</exception>
        public Task RegisterTraversalAsync(DHTPeer traversal, CancellationToken cancellationToken = default)
        {
            return _assistants.RegisterTraversalAsync(traversal, cancellationToken);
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
        public Task<bool> TryPunchAsync(DHTPeer peer, DHTPeer traversal, DHTTransport transport, CancellationToken cancellationToken = default)
        {
            return _punching.TryPunchAsync(peer, traversal, transport, cancellationToken);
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
                work.Add(_keepAlive.Work);
                foreach (var session in _sessions.SessionsLocked())
                {
                    work.Add(session.Work);
                }
                work.AddRange(_punches.WorkLocked());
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
    }
}
