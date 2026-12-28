using System;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Learns the signed contacts of nodes of which only an endpoint is known.</summary>
    internal sealed class HelloClient
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The owned socket listeners and exchange implementation.</summary>
        private readonly SocketTransport _transport;
        /// <summary>The signed local contact.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The transmission statistics of contacted peers.</summary>
        private readonly PeerStatisticsStore _statistics;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        internal HelloClient(PeerLink link, PeerDirectory peers)
        {
            _context = link.Context;
            _transport = link.Transport;
            _contact = link.Contact;
            _statistics = link.Statistics;
            _peers = peers;
        }

        /// <summary>Learns the signed contact listening at an endpoint, whoever it belongs to.</summary>
        /// <param name="endpoint">The remote endpoint, tried with one transport and then with the other one at the same port.</param>
        /// <param name="first">The transport to try first.</param>
        /// <param name="cancellationToken">Cancels the exchange.</param>
        /// <returns>The authenticated remote contact at the endpoint that answered.</returns>
        /// <exception cref="IOException">Neither transport answered.</exception>
        /// <exception cref="OperationCanceledException">The exchange was cancelled.</exception>
        internal async Task<DHTPeer> HelloAsync(IPEndPoint endpoint, DHTTransport first, CancellationToken cancellationToken)
        {
            Exception? last = null;
            for (var attempt = 0; attempt < 2; attempt++)
            {
                var transport = attempt == 0 ? first : NodeContext.OtherTransport(first);
                try
                {
                    return await HelloAtAsync(transport, endpoint, null, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception) || exception is OperationCanceledException)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    last = exception;
                }
            }
            throw new IOException("The endpoint did not answer a Hello request.", last);
        }

        /// <summary>
        /// Sends one signed Hello request through one transport and admits the authenticated responder as reachable at that
        /// endpoint.
        /// </summary>
        /// <param name="transport">The transport.</param>
        /// <param name="endpoint">The remote endpoint.</param>
        /// <param name="expectedNodeId">The identity that must answer, or null to accept any identity other than this node's.</param>
        /// <param name="cancellationToken">Cancels the exchange.</param>
        /// <returns>The authenticated remote contact at the endpoint that answered.</returns>
        /// <exception cref="IOException">The endpoint did not answer.</exception>
        /// <exception cref="CryptographicException">The response was forged, miscorrelated or signed by another identity.</exception>
        /// <exception cref="OperationCanceledException">The exchange was cancelled.</exception>
        internal async Task<DHTPeer> HelloAtAsync(DHTTransport transport, IPEndPoint endpoint, string? expectedNodeId,
            CancellationToken cancellationToken)
        {
            var request = new Packet(_contact.LocalContact, Crypto.Random(16), (byte)Operation.Hello, ReadOnlyMemory<byte>.Empty);
            var counter = new TransmissionCounter();
            using var encoded = await _transport.ExchangeAtAsync(transport, endpoint, request.SealHello(_context.Identity), cancellationToken, counter)
                .ConfigureAwait(false);
            // The contact read below is a copy, so the frame is released when this method ends.
            var response = Packet.Open(_context.Identity, encoded.Bytes);
            var isAcceptedSender = response.Sender.NodeId != _context.NodeId && _context.HasRequiredWork(response.Sender);
            var isCorrelated = isAcceptedSender && response.Kind == (request.Kind | 128)
                && CryptographicOperations.FixedTimeEquals(response.RequestId.Span, request.RequestId.Span);
            var isExpectedNode = expectedNodeId == null || response.Sender.NodeId == expectedNodeId;
            if (!isCorrelated || !isExpectedNode)
            {
                throw new CryptographicException("Hello response sender, operation or correlation mismatch.");
            }
            using var reader = new Wire(ResponseStatus.ReadResult(response.Body));
            reader.End();
            // The endpoint answered authentically, which proves the responder is reachable there.
            var peer = DHTPeer.Observed(response.Sender, transport, endpoint);
            _peers.ObservePeer(response.Sender, peer.Endpoints[0]);
            // The responder is unknown until it answers, so only answered Hello exchanges enter its statistics.
            _statistics.RecordTransmissions(response.Sender.NodeId, transport, endpoint, counter);
            return peer;
        }
    }
}
