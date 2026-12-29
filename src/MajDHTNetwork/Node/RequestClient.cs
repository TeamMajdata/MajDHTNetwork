using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Performs authenticated requests to peers, directly or over a path punched with the help of a Traversal node.</summary>
    internal sealed class RequestClient
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed local contact.</summary>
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
        /// <summary>The contacts of named Traversal nodes.</summary>
        private readonly TraversalResolver _resolver;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="planner">The bounded route selection.</param>
        /// <param name="direct">The exchange over punched, hosted and observed direct routes.</param>
        /// <param name="punching">The negotiation of direct paths through a Traversal node.</param>
        /// <param name="resolver">The contacts of named Traversal nodes.</param>
        internal RequestClient(PeerLink link, PeerDirectory peers, RoutePlanner planner, DirectExchanger direct, PunchCoordinator punching,
            TraversalResolver resolver)
        {
            _context = link.Context;
            _contact = link.Contact;
            _exchange = link.Exchange;
            _peers = peers;
            _planner = planner;
            _direct = direct;
            _punching = punching;
            _resolver = resolver;
        }

        /// <summary>Performs an authenticated RPC, directly or over a punched path.</summary>
        /// <param name="peer">The final recipient at its observed endpoints.</param>
        /// <param name="operation">The operation.</param>
        /// <param name="body">The encoded operation arguments.</param>
        /// <param name="cancellationToken">The operation lifetime.</param>
        /// <param name="routing">How much effort to spend on reaching the recipient.</param>
        /// <returns>The authenticated response, which the caller releases by disposing it after copying whatever it keeps.</returns>
        /// <exception cref="RequestRejectedException">The recipient rejected the request.</exception>
        /// <exception cref="IOException">All permitted routes failed.</exception>
        internal async Task<PeerResponse> RequestAsync(DHTPeer peer, Operation operation, ReadOnlyMemory<byte> body, CancellationToken cancellationToken,
            RequestRouting routing = RequestRouting.DirectOrPunched)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var request = new Packet(_contact.LocalContact, Crypto.Random(16), (byte)operation, body);
            var envelope = request.Seal(_context.Identity, peer.Contact);
            OwnedPacket response;
            IPAddress address;
            DHTEndpoint? observed = null;
            try
            {
                var direct = routing == RequestRouting.DirectOnly
                    ? await ExchangeWithinBudgetAsync(peer, envelope, cancellationToken).ConfigureAwait(false)
                    : await _direct.ExchangeDirectAsync(peer, envelope, routing, cancellationToken).ConfigureAwait(false);
                response = _exchange.AuthenticateResponse(direct.Response, peer.Contact, request);
                observed = direct.Observed;
                address = direct.Address;
            }
            catch (Exception exception) when (PeerExchange.IsPeerFailure(exception) && routing == RequestRouting.DirectOrPunched
                && !OutgoingLimitException.Explains(exception))
            {
                (response, address) = await ExchangePunchedAsync(peer, envelope, request, cancellationToken).ConfigureAwait(false);
            }
            var responder = response.Packet.Sender;
            try
            {
                _peers.ObservePeer(responder, observed);
            }
            catch
            {
                response.Dispose();
                throw;
            }
            return new PeerResponse(PeerExchange.TakeResponseBody(response), responder, observed, address);
        }

        /// <summary>Races the direct routes to a peer within one request timeout in total.</summary>
        /// <param name="peer">The final recipient at its observed endpoints.</param>
        /// <param name="envelope">The final recipient's ciphertext.</param>
        /// <param name="cancellationToken">The operation lifetime.</param>
        /// <returns>The first encrypted response.</returns>
        /// <exception cref="IOException">No direct route answered in time.</exception>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        private async Task<DirectExchange> ExchangeWithinBudgetAsync(DHTPeer peer, ReadOnlyMemory<byte> envelope, CancellationToken cancellationToken)
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            budget.CancelAfter(_context.Options.RequestTimeout);
            try
            {
                return await _direct.ExchangeDirectAsync(peer, envelope, RequestRouting.DirectOnly, budget.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested && !_context.Lifetime.IsCancellationRequested)
            {
                throw new IOException("No direct route answered within the request timeout.", exception);
            }
        }

        /// <summary>
        /// Punches a path through the Traversal nodes chosen by the route selector after every direct route failed, and repeats
        /// the request over the first path that opens.
        /// </summary>
        /// <param name="destination">The unreachable final recipient.</param>
        /// <param name="envelope">The final recipient's ciphertext.</param>
        /// <param name="request">The request whose response must be authenticated.</param>
        /// <param name="cancellationToken">The operation lifetime.</param>
        /// <returns>The authenticated response over the first usable path, released by disposing it, and the address that answered.</returns>
        /// <exception cref="IOException">No selected Traversal node opened a usable path to the destination.</exception>
        private async Task<(OwnedPacket Response, IPAddress Address)> ExchangePunchedAsync(DHTPeer destination, ReadOnlyMemory<byte> envelope, Packet request,
            CancellationToken cancellationToken)
        {
            var preferred = _context.Options.PreferredTransport;
            foreach (var named in _planner.SelectTraversalNodes(destination))
            {
                DHTPeer traversal;
                try
                {
                    traversal = await _resolver.ResolveAsync(named, cancellationToken).ConfigureAwait(false);
                }
                catch (IOException exception)
                {
                    _context.Log(LogLevel.Debug, "A selected Traversal node is unusable: ", exception);
                    continue;
                }
                // A path can accept the small probes and still drop the request, so each transport is tried on its own.
                foreach (var transport in new[] { preferred, NodeContext.OtherTransport(preferred) })
                {
                    try
                    {
                        if (await _punching.TryPunchAsync(destination, traversal, transport, cancellationToken).ConfigureAwait(false))
                        {
                            var direct = await _direct.ExchangeDirectAsync(destination, envelope, RequestRouting.DirectOrPunched, cancellationToken).ConfigureAwait(false);
                            return (_exchange.AuthenticateResponse(direct.Response, destination.Contact, request), direct.Address);
                        }
                    }
                    catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        _context.Log(LogLevel.Debug, "Punched path failed: ", exception);
                    }
                }
            }
            throw new IOException("No direct or punched path reached the destination.");
        }
    }
}
