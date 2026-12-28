using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Performs authenticated requests to peers, directly or with the help of Traversal nodes and Forwarders.</summary>
    internal sealed class RequestClient
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The authenticated exchange with one peer endpoint.</summary>
        private readonly PeerExchange _exchange;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The bounded route selection.</summary>
        private readonly RoutePlanner _planner;
        /// <summary>The exchange over punched, hosted and observed direct routes.</summary>
        private readonly DirectExchanger _direct;
        /// <summary>The negotiation of direct paths through a Traversal node.</summary>
        private readonly PunchCoordinator _punching;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="planner">The bounded route selection.</param>
        /// <param name="direct">The exchange over punched, hosted and observed direct routes.</param>
        /// <param name="punching">The negotiation of direct paths through a Traversal node.</param>
        internal RequestClient(PeerLink link, PeerDirectory peers, RoutePlanner planner, DirectExchanger direct, PunchCoordinator punching)
        {
            _context = link.Context;
            _contact = link.Contact;
            _exchange = link.Exchange;
            _peers = peers;
            _planner = planner;
            _direct = direct;
            _punching = punching;
        }

        /// <summary>Performs an authenticated RPC, directly or with explicit or automatic assistance.</summary>
        /// <param name="peer">The final recipient at its observed endpoints.</param>
        /// <param name="operation">The operation.</param>
        /// <param name="body">The encoded operation arguments.</param>
        /// <param name="cancellationToken">The operation lifetime.</param>
        /// <param name="forwarder">An explicit Forwarder, or null to try direct access first.</param>
        /// <param name="allowAssisted">Whether direct failure may fall back to hinted and routed Traversal and Forwarder nodes.</param>
        /// <returns>The authenticated response body, which the caller releases by disposing it after copying whatever it keeps.</returns>
        /// <exception cref="IOException">All permitted routes failed or a peer rejected the request.</exception>
        internal async Task<OwnedMemory> RequestAsync(DHTPeer peer, Operation operation, ReadOnlyMemory<byte> body, CancellationToken cancellationToken,
            DHTPeer? forwarder = null, bool allowAssisted = true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var request = new Packet(_contact.LocalContact, Crypto.Random(16), (byte)operation, body);
            var envelope = request.Seal(_context.Identity, peer.Contact);
            OwnedPacket response;
            DHTEndpoint? observed = null;
            if (forwarder != null)
            {
                response = _exchange.AuthenticateResponse(await RelayThroughAsync(forwarder, peer, envelope, cancellationToken).ConfigureAwait(false), peer.Contact, request);
            }
            else
            {
                try
                {
                    var direct = await _direct.ExchangeDirectAsync(peer, envelope, cancellationToken).ConfigureAwait(false);
                    response = _exchange.AuthenticateResponse(direct.Response, peer.Contact, request);
                    observed = direct.Observed;
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception) && allowAssisted && operation != Operation.Forward)
                {
                    response = await FindAssistedAsync(peer, envelope, request, cancellationToken).ConfigureAwait(false);
                }
            }
            try
            {
                _peers.ObservePeer(response.Packet.Sender, observed);
            }
            catch
            {
                response.Dispose();
                throw;
            }
            return PeerExchange.TakeResponseBody(response);
        }

        /// <summary>Takes the opaque envelope out of a Forward result, releasing the frame when the result is malformed.</summary>
        /// <param name="response">The authenticated result body, which must not be disposed afterwards.</param>
        /// <returns>The envelope view, releasing the frame when disposed.</returns>
        /// <exception cref="InvalidDataException">The result is malformed; the frame has been released.</exception>
        internal static OwnedMemory NarrowEnvelope(OwnedMemory response)
        {
            try
            {
                using var reader = new Wire(response.Bytes);
                return response.Narrow(ForwardMessage.ReadEnvelopeResponse(reader));
            }
            catch
            {
                response.Dispose();
                throw;
            }
        }

        /// <summary>Tries the assisted routes chosen by the route selector after every direct route failed.</summary>
        /// <param name="destination">The unreachable final recipient.</param>
        /// <param name="envelope">The final recipient's ciphertext.</param>
        /// <param name="request">The request whose response must be authenticated.</param>
        /// <param name="cancellationToken">The operation lifetime.</param>
        /// <returns>The authenticated response from the first successful route, released by disposing it.</returns>
        /// <exception cref="IOException">No selected Traversal or Forwarder node could reach the destination.</exception>
        private async Task<OwnedPacket> FindAssistedAsync(DHTPeer destination, ReadOnlyMemory<byte> envelope, Packet request, CancellationToken cancellationToken)
        {
            foreach (var route in _planner.SelectAssistedRoutes(destination))
            {
                try
                {
                    return await AssistedRouteAsync(route.Assistant, destination, envelope, request, route.AttemptPunch && _context.Options.EnableNatTraversal,
                        cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _context.Log(LogLevel.Debug, "Assisted route failed: ", exception);
                }
            }
            throw new IOException("No known Traversal or Forwarder node could reach the destination.");
        }

        /// <summary>
        /// Tries an introduced direct path through an assistant that coordinates traversal, then forwarding through the same
        /// assistant when it is a Forwarder.
        /// </summary>
        /// <param name="assistant">The assisting Traversal or Forwarder node.</param>
        /// <param name="destination">The final recipient.</param>
        /// <param name="envelope">The final recipient's ciphertext.</param>
        /// <param name="request">The request whose response must be authenticated.</param>
        /// <param name="punch">Whether to attempt hole punching first.</param>
        /// <param name="cancellationToken">The operation lifetime.</param>
        /// <returns>The authenticated response, released by disposing it.</returns>
        /// <exception cref="IOException">The assistant could not reach the destination.</exception>
        private async Task<OwnedPacket> AssistedRouteAsync(DHTPeer assistant, DHTPeer destination, ReadOnlyMemory<byte> envelope, Packet request,
            bool punch, CancellationToken cancellationToken)
        {
            if (punch && (assistant.Capabilities & DHTCapabilities.Traversal) != 0)
            {
                var preferred = _context.Options.PreferredTransport;
                if (await _punching.TryPunchAsync(destination, assistant, preferred, cancellationToken).ConfigureAwait(false)
                    || await _punching.TryPunchAsync(destination, assistant, NodeContext.OtherTransport(preferred), cancellationToken).ConfigureAwait(false))
                {
                    try
                    {
                        var direct = (await _direct.ExchangeDirectAsync(destination, envelope, cancellationToken).ConfigureAwait(false)).Response;
                        return _exchange.AuthenticateResponse(direct, destination.Contact, request);
                    }
                    catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        _context.Log(LogLevel.Debug, "Introduced path failed; trying the assistant as forwarder: ", exception);
                    }
                }
            }
            if ((assistant.Capabilities & DHTCapabilities.Forwarder) == 0)
            {
                throw new IOException("The assistant does not forward traffic.");
            }
            var result = await RelayThroughAsync(assistant, destination, envelope, cancellationToken).ConfigureAwait(false);
            return _exchange.AuthenticateResponse(result, destination.Contact, request);
        }

        /// <summary>Wraps an already sealed request in a Relay action to a Forwarder.</summary>
        /// <param name="forwarder">The Forwarder.</param>
        /// <param name="destination">The final recipient.</param>
        /// <param name="envelope">The end-to-end encrypted inner request.</param>
        /// <param name="cancellationToken">The request lifetime.</param>
        /// <returns>The opaque end-to-end encrypted reply, a view inside the Forwarder's response frame that releases the frame.</returns>
        /// <exception cref="IOException">The peer cannot forward this request or did not answer.</exception>
        private async Task<OwnedMemory> RelayThroughAsync(DHTPeer forwarder, DHTPeer destination, ReadOnlyMemory<byte> envelope, CancellationToken cancellationToken)
        {
            if (forwarder.NodeId == destination.NodeId || forwarder.NodeId == _context.NodeId || (forwarder.Capabilities & DHTCapabilities.Forwarder) == 0)
            {
                throw new IOException("The selected peer cannot forward this request.");
            }
            using var body = new Wire();
            ForwardMessage.WriteRelayRequest(body, destination.NodeId, envelope.Span);
            var response = await RequestAsync(forwarder, Operation.Forward, body.WrittenMemory, cancellationToken, allowAssisted: false).ConfigureAwait(false);
            return NarrowEnvelope(response);
        }
    }
}
