using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Forwards opaque envelopes between peers and hosts the sessions through which it reaches them.</summary>
    internal sealed class ForwardService
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The registrations and forwarding sessions other nodes hold with this node.</summary>
        private readonly HostedRegistry _hosted;
        /// <summary>The active direct introductions.</summary>
        private readonly PunchSessions _punches;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The authenticated requests to peers.</summary>
        private readonly RequestClient _requests;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="hosted">The registrations and forwarding sessions other nodes hold with this node.</param>
        /// <param name="punches">The active direct introductions.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="requests">The authenticated requests to peers.</param>
        internal ForwardService(NodeContext context, HostedRegistry hosted, PunchSessions punches,
            PeerDirectory peers, RequestClient requests)
        {
            _context = context;
            _hosted = hosted;
            _punches = punches;
            _peers = peers;
            _requests = requests;
        }

        /// <summary>Opens or refreshes the forwarding session of an authenticated direct sender at its observed source.</summary>
        /// <param name="packet">The authenticated requester.</param>
        /// <param name="request">The operation arguments after the action byte.</param>
        /// <param name="origin">The transport, socket source and delivering Forwarder of the request.</param>
        /// <param name="response">The encoder receiving the observed endpoint.</param>
        /// <exception cref="IOException">This node is not a Forwarder or its session registry is full.</exception>
        /// <exception cref="InvalidDataException">The request is invalid or was not sent directly.</exception>
        internal void OpenSession(Packet packet, Wire request, RequestOrigin origin, Wire response)
        {
            origin.RequireDirect();
            RequireForwarding();
            ForwardMessage.ReadSessionRequest(request);
            lock (_context.Gate)
            {
                _punches.PruneAssistanceStateLocked();
                _hosted.RegisterForwardSessionLocked(packet.Sender, origin.Transport, origin.Endpoint);
            }
            ForwardMessage.WriteSessionResponse(response, origin.Endpoint);
        }

        /// <summary>Relays an opaque envelope to its destination and returns the destination's opaque reply.</summary>
        /// <param name="packet">The authenticated requester.</param>
        /// <param name="request">The operation arguments after the action byte.</param>
        /// <param name="response">The encoder receiving the reply.</param>
        /// <param name="cancellationToken">The handler lifetime.</param>
        /// <returns>Completion after the reply was written.</returns>
        /// <exception cref="IOException">This node is not a Forwarder, or the destination is unknown or did not answer.</exception>
        /// <exception cref="InvalidDataException">The request is invalid.</exception>
        internal async Task RelayAsync(Packet packet, Wire request, Wire response, CancellationToken cancellationToken)
        {
            RequireForwarding();
            var relay = ForwardMessage.ReadRelayRequest(request);
            var destination = ForwardDestination(relay.DestinationId);
            if (destination == null || destination.NodeId == packet.Sender.NodeId)
            {
                throw new IOException("The destination must hold a forwarding session or be an already known peer.");
            }
            using var relayed = await DeliverAsync(destination, relay.Envelope, cancellationToken).ConfigureAwait(false);
            ForwardMessage.WriteEnvelopeResponse(response, relayed.Bytes.Span);
        }

        /// <summary>Rejects session and relay requests when this node does not forward traffic.</summary>
        /// <exception cref="IOException">The Forwarder capability is disabled.</exception>
        private void RequireForwarding()
        {
            if ((_context.Options.Capabilities & DHTCapabilities.Forwarder) == 0)
            {
                throw new IOException("Forwarding is disabled.");
            }
        }

        /// <summary>Finds the destination of a relayed envelope among the hosted forwarding sessions and the routed peers.</summary>
        /// <param name="target">The destination node identifier.</param>
        /// <returns>The destination at its session bindings or observed endpoints, or null when it is unknown.</returns>
        private DHTPeer? ForwardDestination(string target)
        {
            lock (_context.Gate)
            {
                _punches.PruneAssistanceStateLocked();
                var session = _hosted.FindForwardSessionLocked(target);
                if (session != null)
                {
                    var endpoints = new List<DHTEndpoint>();
                    foreach (var binding in session.Bindings)
                    {
                        endpoints = new List<DHTEndpoint>(DHTPeer.Merge(endpoints, DHTEndpoint.Observed(binding.Key, binding.Value.Endpoint)));
                    }
                    return new DHTPeer(session.Peer, endpoints);
                }
            }
            foreach (var peer in _peers.RoutedPeers(target, _context.Options.BucketSize))
            {
                if (peer.NodeId == target)
                {
                    return peer;
                }
            }
            return null;
        }

        /// <summary>Delivers a relayed envelope to its destination inside this Forwarder's own authenticated request.</summary>
        /// <param name="destination">The destination at its session bindings or observed endpoints.</param>
        /// <param name="envelope">The origin's envelope, sealed to the destination.</param>
        /// <param name="cancellationToken">The request lifetime.</param>
        /// <returns>The destination's opaque response envelope, a view inside the response frame that releases the frame.</returns>
        /// <exception cref="IOException">The destination did not answer or rejected the delivery.</exception>
        private async Task<OwnedMemory> DeliverAsync(DHTPeer destination, ReadOnlyMemory<byte> envelope, CancellationToken cancellationToken)
        {
            using var body = new Wire();
            ForwardMessage.WriteDeliverRequest(body, envelope.Span);
            var response = await _requests.RequestAsync(destination, Operation.Forward, body.WrittenMemory, cancellationToken, allowAssisted: false).ConfigureAwait(false);
            return RequestClient.NarrowEnvelope(response);
        }
    }
}
