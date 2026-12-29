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
        /// <summary>The signed local contact.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The answers to lookup, store and block requests.</summary>
        private readonly ContentService _content;
        /// <summary>The introductions of registered peers.</summary>
        private readonly TraversalService _traversal;
        /// <summary>The replies retained to answer repeated requests.</summary>
        private readonly ReplayCache _replays;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="content">The answers to lookup, store and block requests.</param>
        /// <param name="traversal">The introductions of registered peers.</param>
        internal RequestDispatcher(PeerLink link, PeerDirectory peers, ContentService content, TraversalService traversal)
        {
            _context = link.Context;
            _contact = link.Contact;
            _peers = peers;
            _content = content;
            _traversal = traversal;
            _replays = new ReplayCache(link.Context);
        }

        /// <summary>Authenticates and deduplicates an incoming encrypted request.</summary>
        /// <param name="encoded">
        /// The opaque envelope in a pooled frame owned by the transport, decrypted in place and released once this method's task
        /// completes, so nothing parsed from it may be retained without a copy.
        /// </param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The actual socket source endpoint.</param>
        /// <param name="cancellationToken">The bounded handler lifetime.</param>
        /// <returns>The final encrypted reply, sealed to the authenticated sender.</returns>
        internal async Task<ReadOnlyMemory<byte>> HandleAsync(ReadOnlyMemory<byte> encoded, DHTTransport transport, IPEndPoint source, CancellationToken cancellationToken)
        {
            var packet = Packet.Open(_context.Identity, encoded);
            if (packet.Kind >= 128 || packet.Sender.NodeId == _context.NodeId || !_context.HasRequiredWork(packet.Sender))
            {
                throw new InvalidDataException("Unexpected incoming response or self request.");
            }
            _peers.AdmitInbound(packet.Sender, transport, source);
            var cached = _replays.ClaimReply(packet, out var owner);
            if (owner)
            {
                try
                {
                    using var body = new Wire();
                    using var response = new Wire();
                    try
                    {
                        await DispatchAsync(packet, transport, source, response, cancellationToken).ConfigureAwait(false);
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
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The actual socket source endpoint.</param>
        /// <param name="response">The encoder receiving the operation result, to be sealed by the caller.</param>
        /// <param name="cancellationToken">The handler lifetime.</param>
        /// <returns>Completion after the result was written.</returns>
        private async Task DispatchAsync(Packet packet, DHTTransport transport, IPEndPoint source, Wire response, CancellationToken cancellationToken)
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
                case Operation.Announce:
                    _content.DispatchAnnounce(packet, request, transport, source);
                    return;
                case Operation.Have:
                    await _content.DispatchHaveAsync(DHTPeer.Observed(packet.Sender, transport, source), request, response, cancellationToken)
                        .ConfigureAwait(false);
                    return;
                case Operation.Block:
                    await _content.DispatchBlockAsync(request, response, cancellationToken).ConfigureAwait(false);
                    return;
                case Operation.Traversal:
                    _traversal.DispatchTraversal(packet, request, transport, source, response);
                    return;
                case Operation.Punch:
                    _traversal.DispatchPunch(packet, transport, source);
                    return;
                case Operation.Hello:
                    // The answer needs no body: its envelope carries this node's signed contact.
                    request.End();
                    return;
                case Operation.Leave:
                    _content.DispatchLeave(packet, request);
                    return;
                default:
                    throw new InvalidDataException("Unsupported operation.");
            }
        }
    }
}
