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
    /// <summary>Exchanges sealed envelopes with one peer endpoint and authenticates the responses.</summary>
    internal sealed class PeerExchange
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The owned socket listeners and exchange implementation.</summary>
        private readonly SocketTransport _transport;
        /// <summary>The transmission statistics of contacted peers.</summary>
        private readonly PeerStatisticsStore _statistics;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="transport">The owned socket listeners and exchange implementation.</param>
        /// <param name="statistics">The transmission statistics of contacted peers.</param>
        internal PeerExchange(NodeContext context, SocketTransport transport, PeerStatisticsStore statistics)
        {
            _context = context;
            _transport = transport;
            _statistics = statistics;
        }

        /// <summary>Exchanges directly with a peer and records the exchange's transmissions in the peer's statistics.</summary>
        /// <param name="peer">The destination peer.</param>
        /// <param name="transport">The transport.</param>
        /// <param name="endpoint">The remote endpoint.</param>
        /// <param name="envelope">The sealed request.</param>
        /// <param name="cancellationToken">The request lifetime.</param>
        /// <returns>The opaque response in its received frame, still requiring authentication and released by the caller.</returns>
        /// <exception cref="IOException">No response arrived.</exception>
        /// <exception cref="OperationCanceledException">The request or node lifetime was cancelled.</exception>
        internal async Task<OwnedMemory> ExchangeCountedAsync(DHTPeer peer, DHTTransport transport, IPEndPoint endpoint,
            ReadOnlyMemory<byte> envelope, CancellationToken cancellationToken)
        {
            var counter = new TransmissionCounter();
            try
            {
                return await _transport.ExchangeAtAsync(transport, endpoint, envelope, cancellationToken, counter).ConfigureAwait(false);
            }
            finally
            {
                _statistics.RecordTransmissions(peer.NodeId, transport, endpoint, counter);
            }
        }

        /// <summary>Authenticates response identity, operation and correlation independently of the chosen route.</summary>
        /// <param name="encoded">
        /// The sealed response in its received frame, which is decrypted in place and must not be authenticated again. The
        /// authenticated packet takes over the frame; a failed authentication releases it before the exception propagates.
        /// </param>
        /// <param name="peer">The expected final responder.</param>
        /// <param name="request">The originating request.</param>
        /// <returns>The authenticated response, released by disposing it.</returns>
        /// <exception cref="CryptographicException">The response was substituted or miscorrelated.</exception>
        internal OwnedPacket AuthenticateResponse(OwnedMemory encoded, DHTContact peer, Packet request)
        {
            try
            {
                var response = Packet.Open(_context.Identity, encoded.Bytes);
                if (response.Sender.NodeId != peer.NodeId || !_context.HasRequiredWork(response.Sender)
                    || !CryptographicOperations.FixedTimeEquals(response.RequestId.Span, request.RequestId.Span)
                    || response.Kind != (request.Kind | 128))
                {
                    throw new CryptographicException("Response sender, work, operation or correlation mismatch.");
                }
                return new OwnedPacket(response, encoded);
            }
            catch
            {
                encoded.Dispose();
                throw;
            }
        }

        /// <summary>Validates the operation status and takes over the response frame as a view of the bounded response body.</summary>
        /// <param name="response">The already authenticated response, which must not be disposed afterwards.</param>
        /// <returns>The operation payload, releasing the response frame when disposed.</returns>
        /// <exception cref="RequestRejectedException">The authenticated peer rejected the request; the frame has been released.</exception>
        /// <exception cref="InvalidDataException">The response framing is malformed; the frame has been released.</exception>
        internal static OwnedMemory TakeResponseBody(OwnedPacket response)
        {
            try
            {
                return response.Narrow(ResponseStatus.ReadResult(response.Packet.Body));
            }
            catch
            {
                response.Dispose();
                throw;
            }
        }

        /// <summary>Identifies recoverable peer-specific protocol and transport failures.</summary>
        /// <param name="exception">The failure.</param>
        /// <returns>Whether another peer may be attempted.</returns>
        internal static bool IsPeerFailure(Exception exception)
        {
            var isTransportFailure = exception is IOException || exception is System.Net.Sockets.SocketException;
            var isProtocolFailure = exception is InvalidDataException || exception is CryptographicException || exception is ArgumentException;
            return isTransportFailure || isProtocolFailure;
        }
    }
}
