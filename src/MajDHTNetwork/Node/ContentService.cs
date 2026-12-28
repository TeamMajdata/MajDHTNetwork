using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Answers lookup, store and block requests of peers from the local index and store.</summary>
    internal sealed class ContentService
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The signed records, provider claims and local content trees.</summary>
        private readonly ContentIndex _index;
        /// <summary>The reader of locally stored blocks.</summary>
        private readonly LocalBlockReader _blocks;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="index">The signed records, provider claims and local content trees.</param>
        /// <param name="blocks">The reader of locally stored blocks.</param>
        internal ContentService(NodeContext context, PeerDirectory peers, ContentIndex index, LocalBlockReader blocks)
        {
            _context = context;
            _peers = peers;
            _index = index;
            _blocks = blocks;
        }

        /// <summary>Answers a lookup with the known record or providers and the nearest lookup hops.</summary>
        /// <param name="request">The operation arguments.</param>
        /// <param name="response">The encoder receiving the result.</param>
        /// <exception cref="InvalidDataException">The request is malformed.</exception>
        internal void DispatchFind(Wire request, Wire response)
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
        }

        /// <summary>Caches an announced record together with the claim of its provider.</summary>
        /// <param name="packet">The authenticated announcement.</param>
        /// <param name="request">The operation arguments.</param>
        /// <param name="origin">The transport, socket source and delivering Forwarder of the request.</param>
        /// <exception cref="IOException">The record quota is full.</exception>
        /// <exception cref="InvalidDataException">The record is malformed, expired, superseded or announced without the Provide capability.</exception>
        internal void DispatchStore(Packet packet, Wire request, RequestOrigin origin)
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
        }

        /// <summary>Serves one block of locally available content.</summary>
        /// <param name="request">The operation arguments.</param>
        /// <param name="response">The encoder receiving the block and its authentication path.</param>
        /// <param name="cancellationToken">The handler lifetime.</param>
        /// <returns>Completion after the block was written.</returns>
        /// <exception cref="IOException">Serving is disabled or the content is not available.</exception>
        /// <exception cref="InvalidDataException">The request is malformed or exceeds the file limit.</exception>
        internal async Task DispatchBlockAsync(Wire request, Wire response, CancellationToken cancellationToken)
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
            var result = await _blocks.ReadServedBlockAsync(block.Record, block.Index, cancellationToken).ConfigureAwait(false);
            BlockMessage.WriteResponse(response, result.Bytes.Span, result.Tree, block.Index);
        }
    }
}
