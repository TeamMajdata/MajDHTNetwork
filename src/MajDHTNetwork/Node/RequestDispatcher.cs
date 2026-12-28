using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Authenticates and deduplicates incoming requests, dispatches them by operation and seals the replies.</summary>
    internal sealed class RequestDispatcher
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The answers to lookup, store and block requests.</summary>
        private readonly ContentService _content;
        /// <summary>The Forwarder role.</summary>
        private readonly ForwardService _forwarding;
        /// <summary>The Traversal role.</summary>
        private readonly TraversalService _traversal;
        /// <summary>The replies retained to answer repeated requests.</summary>
        private readonly ReplayCache _replays;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="content">The answers to lookup, store and block requests.</param>
        /// <param name="forwarding">The Forwarder role.</param>
        /// <param name="traversal">The Traversal role.</param>
        internal RequestDispatcher(PeerLink link, PeerDirectory peers, ContentService content,
            ForwardService forwarding, TraversalService traversal)
        {
            _context = link.Context;
            _contact = link.Contact;
            _peers = peers;
            _content = content;
            _forwarding = forwarding;
            _traversal = traversal;
            _replays = new ReplayCache(link.Context);
        }

        /// <summary>Authenticates and deduplicates an incoming encrypted request that arrived directly from its sender.</summary>
        /// <param name="encoded">
        /// The opaque envelope in a pooled frame owned by the transport, decrypted in place and released once this method's task
        /// completes, so nothing parsed from it may be retained without a copy.
        /// </param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The actual socket source endpoint.</param>
        /// <param name="cancellationToken">The bounded handler lifetime.</param>
        /// <returns>The final encrypted reply.</returns>
        internal Task<ReadOnlyMemory<byte>> HandleAsync(ReadOnlyMemory<byte> encoded, DHTTransport transport, IPEndPoint source, CancellationToken cancellationToken)
        {
            return HandleAsync(encoded, new RequestOrigin(transport, source, null), cancellationToken);
        }

        /// <summary>Authenticates and deduplicates an incoming encrypted request from a direct sender or from a Forwarder.</summary>
        /// <param name="encoded">The exclusively owned opaque envelope, decrypted in place; nothing parsed from it may be retained without a copy.</param>
        /// <param name="origin">The transport and socket source the envelope arrived from, and the Forwarder that delivered it, if any.</param>
        /// <param name="cancellationToken">The bounded handler lifetime.</param>
        /// <returns>The final encrypted reply, sealed to the authenticated sender.</returns>
        private async Task<ReadOnlyMemory<byte>> HandleAsync(ReadOnlyMemory<byte> encoded, RequestOrigin origin, CancellationToken cancellationToken)
        {
            var packet = Packet.Open(_context.Identity, encoded);
            if (packet.Kind >= 128 || packet.Sender.NodeId == _context.NodeId || !_context.HasRequiredWork(packet.Sender))
            {
                throw new InvalidDataException("Unexpected incoming response or self request.");
            }
            if (origin.IsDirect)
            {
                _peers.AdmitInbound(packet.Sender, origin.Transport, origin.Endpoint);
            }
            else
            {
                // The socket source is the Forwarder, so the sender is refreshed without learning an endpoint for it.
                _peers.ObservePeer(packet.Sender, null);
            }
            var cached = _replays.ClaimReply(packet, out var owner);
            if (owner)
            {
                try
                {
                    using var body = new Wire();
                    using var response = new Wire();
                    try
                    {
                        await DispatchAsync(packet, origin, response, cancellationToken).ConfigureAwait(false);
                        ResponseStatus.WriteSuccess(body, response.WrittenSpan);
                    }
                    catch (Exception exception)
                    {
                        _context.Log(LogLevel.Debug, "Request rejected: ", exception);
                        ResponseStatus.WriteRejection(body);
                    }
                    var reply = new Packet(_contact.LocalContact, packet.RequestId, (byte)(packet.Kind | 128), body.WrittenMemory);
                    cached.Completion.TrySetResult(reply.Seal(_context.Identity, packet.Sender));
                }
                catch (Exception exception)
                {
                    cached.Completion.TrySetException(exception);
                }
            }
            return await cached.Completion.Task.ConfigureAwait(false);
        }

        /// <summary>Executes a bounded authenticated node operation and writes its unencrypted result into a pooled encoder.</summary>
        /// <param name="packet">The authenticated request.</param>
        /// <param name="origin">The transport, socket source and delivering Forwarder of the request.</param>
        /// <param name="response">The encoder receiving the operation result, to be sealed by the caller.</param>
        /// <param name="cancellationToken">The handler lifetime.</param>
        /// <returns>Completion after the result was written.</returns>
        private async Task DispatchAsync(Packet packet, RequestOrigin origin, Wire response, CancellationToken cancellationToken)
        {
            using var request = new Wire(packet.Body);
            switch ((Operation)packet.Kind)
            {
                case Operation.Ping:
                    request.End();
                    return;
                case Operation.Find:
                    _content.DispatchFind(request, response);
                    return;
                case Operation.Store:
                    _content.DispatchStore(packet, request, origin);
                    return;
                case Operation.Block:
                    await _content.DispatchBlockAsync(request, response, cancellationToken).ConfigureAwait(false);
                    return;
                case Operation.Forward:
                    await DispatchForwardAsync(packet, request, origin, response, cancellationToken).ConfigureAwait(false);
                    return;
                case Operation.Traversal:
                    origin.RequireDirect();
                    await _traversal.DispatchTraversalAsync(packet, request, origin.Transport, origin.Endpoint, response, cancellationToken).ConfigureAwait(false);
                    return;
                case Operation.Punch:
                    origin.RequireDirect();
                    _traversal.DispatchPunch(packet, origin.Transport, origin.Endpoint);
                    return;
                case Operation.Hello:
                    origin.RequireDirect();
                    HelloMessage.ReadRequest(request);
                    HelloMessage.WriteResponse(response, origin.Endpoint);
                    return;
                case Operation.Probe:
                    origin.RequireDirect();
                    _traversal.DispatchProbe(packet, origin.Transport);
                    return;
                default:
                    throw new InvalidDataException("Unsupported operation.");
            }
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
                    var inner = ForwardMessage.ReadDeliverRequest(request, _context.NodeId);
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
