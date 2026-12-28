using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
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
        /// <summary>Authenticates and deduplicates an incoming encrypted request that arrived directly from its sender.</summary>
        /// <param name="encoded">
        /// The opaque envelope in a pooled frame owned by the transport, decrypted in place and released once this method's task
        /// completes, so nothing parsed from it may be retained without a copy.
        /// </param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The actual socket source endpoint.</param>
        /// <param name="cancellationToken">The bounded handler lifetime.</param>
        /// <returns>The final encrypted reply.</returns>
        private Task<ReadOnlyMemory<byte>> HandleAsync(ReadOnlyMemory<byte> encoded, DHTTransport transport, IPEndPoint source, CancellationToken cancellationToken)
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
            if (packet.Kind >= 128 || packet.Sender.NodeId == NodeId || !_context.HasRequiredWork(packet.Sender))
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
                {
                    var find = FindMessage.ReadRequest(request);
                    var target = find.Target;
                    var routingId = find.Mode == FindMode.Record ? DHTKey.Parse(target).RoutingId : target;
                    Crypto.ParseHash(routingId);
                    var record = find.Mode == FindMode.Record ? _index.FindLiveRecord(target) : null;
                    IReadOnlyList<DHTPeer> providers;
                    if (find.Mode == FindMode.Providers)
                    {
                        providers = _index.LocalProviders(target);
                    }
                    else if (record == null || record.IsWithdrawn)
                    {
                        providers = Array.Empty<DHTPeer>();
                    }
                    else
                    {
                        providers = _index.LocalProviders(record.FileHash);
                    }
                    FindMessage.WriteResponse(response, record, _peers.RoutedPeers(routingId, _context.Options.BucketSize), providers);
                    return;
                }
                case Operation.Store:
                {
                    var record = StoreMessage.ReadRequest(request);
                    // A withdrawal is signed by its publisher and claims no content, so any node may replicate it.
                    if (!record.IsWithdrawn && (packet.Sender.Capabilities & DHTCapabilities.Provide) == 0)
                    {
                        throw new InvalidDataException("A provider capability is required to announce content.");
                    }
                    // A forwarded announcement reveals no endpoint of the provider; its forwarder's network counts towards the limit.
                    DHTPeer? provider;
                    if (record.IsWithdrawn)
                    {
                        provider = null;
                    }
                    else if (origin.IsDirect)
                    {
                        provider = DHTPeer.Observed(packet.Sender, origin.Transport, origin.Endpoint);
                    }
                    else
                    {
                        provider = new DHTPeer(packet.Sender, Array.Empty<DHTEndpoint>());
                    }
                    _index.CacheRecord(record, provider, origin.Endpoint.Address);
                    return;
                }
                case Operation.Block:
                {
                    if ((_context.Options.Capabilities & DHTCapabilities.Provide) == 0)
                    {
                        throw new IOException("Content serving is disabled.");
                    }
                    var block = BlockMessage.ReadRequest(request);
                    if (block.Record.Length > _context.Options.MaxFileSize)
                    {
                        throw new InvalidDataException("The requested file exceeds the node's file limit.");
                    }
                    var result = await ReadServedBlockAsync(block.Record, block.Index, cancellationToken).ConfigureAwait(false);
                    BlockMessage.WriteResponse(response, result.Bytes.Span, result.Tree, block.Index);
                    return;
                }
                case Operation.Forward:
                    await DispatchForwardAsync(packet, request, origin, response, cancellationToken).ConfigureAwait(false);
                    return;
                case Operation.Traversal:
                    RequireDirect(origin);
                    await DispatchTraversalAsync(packet, request, origin.Transport, origin.Endpoint, response, cancellationToken).ConfigureAwait(false);
                    return;
                case Operation.Punch:
                    RequireDirect(origin);
                    _punches.DispatchPunch(packet, origin.Transport, origin.Endpoint);
                    return;
                case Operation.Hello:
                    RequireDirect(origin);
                    HelloMessage.ReadRequest(request);
                    HelloMessage.WriteResponse(response, origin.Endpoint);
                    return;
                case Operation.Probe:
                    RequireDirect(origin);
                    DispatchProbe(packet, origin.Transport);
                    return;
                default:
                    throw new InvalidDataException("Unsupported operation.");
            }
        }

        /// <summary>Rejects a control operation whose observed source would be a Forwarder instead of the sender.</summary>
        /// <param name="origin">The request origin.</param>
        /// <exception cref="InvalidDataException">The request was delivered by a Forwarder.</exception>
        private static void RequireDirect(RequestOrigin origin)
        {
            if (!origin.IsDirect)
            {
                throw new InvalidDataException("Endpoint-observing operations cannot be forwarded.");
            }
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
        private async Task<OwnedMemory> RequestAsync(DHTPeer peer, Operation operation, ReadOnlyMemory<byte> body, CancellationToken cancellationToken,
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
                    var direct = await ExchangeDirectAsync(peer, envelope, cancellationToken).ConfigureAwait(false);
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
                if (await TryPunchAsync(destination, assistant, preferred, cancellationToken).ConfigureAwait(false)
                    || await TryPunchAsync(destination, assistant, NodeContext.OtherTransport(preferred), cancellationToken).ConfigureAwait(false))
                {
                    try
                    {
                        var direct = (await ExchangeDirectAsync(destination, envelope, cancellationToken).ConfigureAwait(false)).Response;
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

        /// <summary>Describes where an incoming request came from: its socket source and, for a forwarded request, the Forwarder.</summary>
        private readonly struct RequestOrigin
        {
            /// <summary>Gets the receiving transport.</summary>
            internal DHTTransport Transport { get; }
            /// <summary>Gets the observed socket source: the sender itself, or the Forwarder that delivered the request.</summary>
            internal IPEndPoint Endpoint { get; }
            /// <summary>Gets the authenticated Forwarder that delivered the request, or null when the sender sent it directly.</summary>
            internal DHTContact? Forwarder { get; }
            /// <summary>Gets whether the socket source is the sender, so the source endpoint is an observation of the sender.</summary>
            internal bool IsDirect => Forwarder == null;

            /// <summary>Creates a request origin.</summary>
            /// <param name="transport">The receiving transport.</param>
            /// <param name="endpoint">The observed socket source.</param>
            /// <param name="forwarder">The delivering Forwarder, or null.</param>
            internal RequestOrigin(DHTTransport transport, IPEndPoint endpoint, DHTContact? forwarder)
            {
                Transport = transport;
                Endpoint = endpoint;
                Forwarder = forwarder;
            }
        }
    }
}
