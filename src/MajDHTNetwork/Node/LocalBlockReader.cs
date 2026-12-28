using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Reads and reauthenticates stored blocks, optionally acquiring content that a peer requests.</summary>
    internal sealed class LocalBlockReader
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed records, provider claims and local content trees.</summary>
        private readonly ContentIndex _index;
        /// <summary>The caller-owned content store.</summary>
        private readonly IDHTContentStore _store;
        /// <summary>The optional caller-supplied source of content that is requested but not served locally.</summary>
        private readonly IDHTContentFallback? _contentFallback;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="index">The signed records, provider claims and local content trees.</param>
        /// <param name="store">The caller-owned content store.</param>
        /// <param name="contentFallback">The optional caller-supplied source of content that is requested but not served locally.</param>
        internal LocalBlockReader(NodeContext context, ContentIndex index, IDHTContentStore store, IDHTContentFallback? contentFallback)
        {
            _context = context;
            _index = index;
            _store = store;
            _contentFallback = contentFallback;
        }

        /// <summary>
        /// Reads a block requested by a peer, first asking the content fallback once when the requested geometry is not
        /// registered locally.
        /// </summary>
        /// <param name="record">The requested signed geometry.</param>
        /// <param name="index">The requested block index.</param>
        /// <param name="cancellationToken">The bounded request lifetime.</param>
        /// <returns>The raw block and its authentication path.</returns>
        /// <exception cref="IOException">The content is not available locally, even after the fallback.</exception>
        /// <exception cref="InvalidDataException">The stored block no longer matches its signed geometry.</exception>
        /// <exception cref="OperationCanceledException">The request lifetime ended.</exception>
        internal async Task<(ReadOnlyMemory<byte> Bytes, MerkleTree Tree)> ReadServedBlockAsync(DHTRecord record, int index,
            CancellationToken cancellationToken)
        {
            if (_contentFallback != null && !_index.IsContentRegistered(record))
            {
                try
                {
                    var acquired = await _contentFallback.TryAcquireAsync(record, cancellationToken).ConfigureAwait(false);
                    _context.Log(LogLevel.Debug, acquired ? "Content fallback made requested content available." : "Content fallback declined a request.");
                }
                catch (Exception exception) when (exception is not OperationCanceledException)
                {
                    _context.Log(LogLevel.Warning, "Content fallback failed: ", exception);
                }
            }
            return await ReadLocalBlockAsync(record, index, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Reads and reauthenticates a stored block before serving it.</summary>
        /// <param name="record">The requested signed geometry.</param>
        /// <param name="index">The requested block index.</param>
        /// <param name="cancellationToken">The storage lifetime.</param>
        /// <returns>The raw block and its authentication path.</returns>
        internal async Task<(ReadOnlyMemory<byte> Bytes, MerkleTree Tree)> ReadLocalBlockAsync(DHTRecord record, int index, CancellationToken cancellationToken)
        {
            var tree = _index.FindLocalTree(record);
            if (tree == null)
            {
                throw new IOException("The requested content geometry is not available locally.");
            }
            var stored = await _store.GetAsync(tree.LeafId(index), cancellationToken).ConfigureAwait(false);
            if (!stored.HasValue)
            {
                throw new IOException("The content block is no longer available in storage.");
            }
            if (stored.Value.Length > record.BlockSize)
            {
                throw new InvalidDataException("The stored block exceeds its signed geometry.");
            }
            var bytes = stored.Value;
            tree.VerifyLocal(record, index, bytes.Span);
            return (bytes, tree);
        }
    }
}
