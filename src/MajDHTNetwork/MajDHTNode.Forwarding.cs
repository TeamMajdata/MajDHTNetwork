using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork
{
    public sealed partial class MajDHTNode
    {
        /// <summary>
        /// Opens a forwarding session with a Forwarder over every common transport and keeps it alive until shutdown, so the
        /// Forwarder can deliver traffic from other peers to this node at the endpoint it observed.
        /// </summary>
        /// <param name="forwarder">A Forwarder at the endpoints observed for it.</param>
        /// <param name="cancellationToken">Cancels the initial session; successful sessions subsequently follow the node lifetime.</param>
        /// <returns>Completion after at least one common transport has opened a session.</returns>
        /// <exception cref="ArgumentException">The peer does not forward traffic or has no observed endpoint.</exception>
        /// <exception cref="InvalidOperationException">The node is not running or NAT traversal is disabled.</exception>
        /// <exception cref="IOException">No common transport opened a session or the Forwarder limit was reached.</exception>
        /// <exception cref="OperationCanceledException">The session was cancelled.</exception>
        public Task RegisterForwarderAsync(DHTPeer forwarder, CancellationToken cancellationToken = default)
        {
            return _assistants.RegisterForwarderAsync(forwarder, cancellationToken);
        }

        /// <summary>Executes an authenticated Forward action: hosts a session, relays an envelope or accepts a delivered one.</summary>
        /// <param name="packet">The authenticated requester.</param>
        /// <param name="request">The operation arguments.</param>
        /// <param name="origin">The transport, socket source and delivering Forwarder of the request.</param>
        /// <param name="response">The encoder receiving the action result.</param>
        /// <param name="cancellationToken">The handler lifetime.</param>
        /// <returns>Completion after the action result was written.</returns>
        /// <exception cref="IOException">This node is not a Forwarder, the destination is unknown or a quota was reached.</exception>
        /// <exception cref="InvalidDataException">The request is invalid or was not sent directly.</exception>
        private async Task DispatchForwardAsync(Packet packet, Wire request, RequestOrigin origin, Wire response, CancellationToken cancellationToken)
        {
            var action = ForwardMessage.ReadAction(request);
            switch (action)
            {
                case ForwardAction.Session:
                    _forwarding.OpenSession(packet, request, origin, response);
                    return;
                case ForwardAction.Relay:
                    await _forwarding.RelayAsync(packet, request, response, cancellationToken).ConfigureAwait(false);
                    return;
                case ForwardAction.Deliver:
                {
                    origin.RequireDirect();
                    if ((packet.Sender.Capabilities & DHTCapabilities.Forwarder) == 0)
                    {
                        throw new InvalidDataException("Only Forwarders may deliver relayed envelopes.");
                    }
                    var inner = ForwardMessage.ReadDeliverRequest(request, NodeId);
                    // The inner request is handled as its origin's own request, with the Forwarder as its socket source.
                    var reply = await HandleAsync(inner, new RequestOrigin(origin.Transport, origin.Endpoint, packet.Sender), cancellationToken)
                        .ConfigureAwait(false);
                    ForwardMessage.WriteEnvelopeResponse(response, reply.Span);
                    return;
                }
                default:
                    throw new InvalidDataException("Invalid forward action.");
            }
        }
    }
}
