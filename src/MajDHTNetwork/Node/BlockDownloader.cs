using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Transfers and authenticates single blocks and gives file downloads the ranking and storage they need.</summary>
    internal sealed class BlockDownloader
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The transmission statistics of contacted peers.</summary>
        private readonly PeerStatisticsStore _statistics;
        /// <summary>The authenticated requests to peers.</summary>
        private readonly RequestClient _requests;
        /// <summary>The reader of locally stored blocks.</summary>
        private readonly LocalBlockReader _blocks;
        /// <summary>The caller-owned content store.</summary>
        private readonly IDHTContentStore _store;
        /// <summary>Gets the options, identity, state lock and lifetime shared by the node.</summary>
        internal NodeContext Context => _context;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="requests">The authenticated requests to peers.</param>
        /// <param name="blocks">The reader of locally stored blocks.</param>
        /// <param name="store">The caller-owned content store.</param>
        internal BlockDownloader(PeerLink link, RequestClient requests, LocalBlockReader blocks, IDHTContentStore store)
        {
            _context = link.Context;
            _statistics = link.Statistics;
            _requests = requests;
            _blocks = blocks;
            _store = store;
        }

        /// <inheritdoc cref="MajDHTNode.ReadBlockAsync(DHTRecord, DHTPeer, int, DHTPeer, CancellationToken)" />
        internal async Task<ReadOnlyMemory<byte>> ReadBlockAsync(DHTRecord record, DHTPeer provider, int index, DHTPeer? forwarder,
            CancellationToken cancellationToken)
        {
            if (record == null || provider == null)
            {
                throw new ArgumentNullException(nameof(record));
            }
            if (record.IsWithdrawn)
            {
                throw new ArgumentException("A withdrawal has no content blocks.", nameof(record));
            }
            if (index < 0 || index >= record.BlockCount)
            {
                throw new ArgumentOutOfRangeException(nameof(index));
            }
            if (record.IsExpired || record.Length > _context.Options.MaxFileSize)
            {
                throw new InvalidDataException("Invalid or oversized manifest.");
            }
            if (provider.NodeId != _context.NodeId)
            {
                RequireDownloader();
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            using var block = await ReadBlockCoreAsync(record, provider, index, forwarder, cancellation.Token).ConfigureAwait(false);
            // A pooled frame never escapes as a public result: a remote block is copied before its frame is released.
            return block.Preserve();
        }

        /// <summary>Reads one block of a validated manifest with a lifetime the caller already linked to the node.</summary>
        /// <param name="record">The validated signed manifest.</param>
        /// <param name="provider">The final content provider.</param>
        /// <param name="index">The validated block index.</param>
        /// <param name="forwarder">An optional Forwarder; null permits direct access with automatic assisted fallback.</param>
        /// <param name="cancellationToken">The transfer lifetime, already linked to the node lifetime.</param>
        /// <returns>
        /// The raw block after exact length, position and Merkle authentication: a stable store view for a local block, or a
        /// view inside the provider's response frame that the caller releases by disposing it.
        /// </returns>
        internal async Task<OwnedMemory> ReadBlockCoreAsync(DHTRecord record, DHTPeer provider, int index, DHTPeer? forwarder,
            CancellationToken cancellationToken)
        {
            if (provider.NodeId == _context.NodeId && forwarder == null)
            {
                return new OwnedMemory((await _blocks.ReadLocalBlockAsync(record, index, cancellationToken).ConfigureAwait(false)).Bytes);
            }
            using var body = new Wire();
            BlockMessage.WriteRequest(body, record, index);
            var response = await _requests.RequestAsync(provider, Operation.Block, body.WrittenMemory, cancellationToken, forwarder).ConfigureAwait(false);
            try
            {
                using var reader = new Wire(response.Bytes);
                return response.Narrow(BlockMessage.ReadResponse(reader, record, index));
            }
            catch
            {
                response.Dispose();
                throw;
            }
        }

        /// <summary>Enforces the local download capability for content transfers.</summary>
        /// <exception cref="InvalidOperationException">Downloading is disabled.</exception>
        internal void RequireDownloader()
        {
            if ((_context.Options.Capabilities & DHTCapabilities.Download) == 0)
            {
                throw new InvalidOperationException("Download capability is required for content transfers.");
            }
        }

        /// <summary>Gets a provider's packet loss rate for ranking.</summary>
        /// <param name="nodeId">The provider's node identifier.</param>
        /// <returns>The loss rate, or zero for an unmeasured provider.</returns>
        internal double PacketLossRate(string nodeId)
        {
            return _statistics.PacketLossRate(nodeId);
        }

        /// <summary>Stores a verified block.</summary>
        /// <param name="leafId">The block's leaf identifier.</param>
        /// <param name="block">The verified block, which the store copies if it keeps it.</param>
        /// <param name="cancellationToken">Cancels storing.</param>
        /// <returns>Completion after the block was stored.</returns>
        /// <exception cref="IOException">The store failed.</exception>
        /// <exception cref="OperationCanceledException">Storing was cancelled.</exception>
        internal ValueTask StoreBlockAsync(string leafId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
        {
            return _store.PutAsync(leafId, block, cancellationToken);
        }
    }
}
