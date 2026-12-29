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
        /// <summary>The content this node serves.</summary>
        private readonly LocalContentTable _contents;
        /// <summary>The reader of locally stored blocks.</summary>
        private readonly LocalBlockReader _blocks;
        /// <summary>The caller-owned content store.</summary>
        private readonly IDHTContentStore _store;
        /// <summary>Gets the options, identity, state lock and lifetime shared by the node.</summary>
        internal NodeContext Context => _context;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="requests">The authenticated requests to peers.</param>
        /// <param name="contents">The content this node serves.</param>
        /// <param name="blocks">The reader of locally stored blocks.</param>
        /// <param name="store">The caller-owned content store.</param>
        internal BlockDownloader(PeerLink link, RequestClient requests, LocalContentTable contents, LocalBlockReader blocks, IDHTContentStore store)
        {
            _context = link.Context;
            _statistics = link.Statistics;
            _requests = requests;
            _contents = contents;
            _blocks = blocks;
            _store = store;
        }

        /// <inheritdoc cref="MajDHTNode.ReadBlockAsync(DHTManifest, DHTPeer, int, CancellationToken)" />
        internal async Task<ReadOnlyMemory<byte>> ReadBlockAsync(DHTManifest manifest, DHTPeer provider, int index, CancellationToken cancellationToken)
        {
            if (manifest == null || provider == null)
            {
                throw new ArgumentNullException(manifest == null ? nameof(manifest) : nameof(provider));
            }
            if (index < 0 || index >= manifest.BlockCount)
            {
                throw new ArgumentOutOfRangeException(nameof(index));
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            using var block = await ReceiveBlockAsync(manifest, provider, index, cancellation.Token).ConfigureAwait(false);
            // A pooled frame never escapes as a public result: a remote block is copied before its frame is released.
            return block.Preserve();
        }

        /// <summary>Reads one block with a lifetime the caller already linked to the node.</summary>
        /// <param name="manifest">The trusted manifest.</param>
        /// <param name="provider">The final content provider.</param>
        /// <param name="index">The validated block index.</param>
        /// <param name="cancellationToken">The transfer lifetime, already linked to the node lifetime.</param>
        /// <returns>
        /// The block after exact length, position and Merkle authentication: a stable store view for a local block, or a view
        /// inside the provider's response frame that the caller releases by disposing it.
        /// </returns>
        internal async Task<ReceivedBlock> ReceiveBlockAsync(DHTManifest manifest, DHTPeer provider, int index, CancellationToken cancellationToken)
        {
            if (provider.NodeId == _context.NodeId)
            {
                var content = _contents.Find(manifest.InfoHash) ?? throw new IOException("The content is not served locally.");
                return new ReceivedBlock(await _blocks.ReadBlockAsync(content, index, cancellationToken).ConfigureAwait(false));
            }
            using var body = new Wire();
            BlockMessage.WriteRequest(body, manifest.InfoHash, index);
            var response = await _requests.RequestAsync(provider, Operation.Block, body.WrittenMemory, cancellationToken).ConfigureAwait(false);
            try
            {
                using var reader = new Wire(response.Body.Bytes);
                return new ReceivedBlock(response.Body, BlockMessage.ReadResponse(reader, manifest, index));
            }
            catch
            {
                response.Dispose();
                throw;
            }
        }

        /// <summary>Gets a provider's packet loss rate for ranking.</summary>
        /// <param name="nodeId">The provider's node identifier.</param>
        /// <returns>The loss rate, or zero for an unmeasured provider.</returns>
        internal double PacketLossRate(string nodeId)
        {
            return _statistics.PacketLossRate(nodeId);
        }

        /// <summary>Adds a verified block to local content, which serves it from then on.</summary>
        /// <param name="content">The content being downloaded.</param>
        /// <param name="index">The block index.</param>
        /// <param name="block">The verified block, which the store copies if it keeps it.</param>
        /// <param name="proof">The packed sibling digests of the block.</param>
        /// <param name="cancellationToken">Cancels storing.</param>
        /// <returns>Completion after the block was stored.</returns>
        /// <exception cref="IOException">The store failed.</exception>
        /// <exception cref="OperationCanceledException">Storing was cancelled.</exception>
        internal async Task KeepBlockAsync(LocalContent content, int index, ReadOnlyMemory<byte> block, ReadOnlyMemory<byte> proof,
            CancellationToken cancellationToken)
        {
            var leafId = content.Learn(index, block.Span, proof.Span);
            await _store.PutAsync(leafId, block, cancellationToken).ConfigureAwait(false);
            content.MarkHeld(index);
        }
    }
}
