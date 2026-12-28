using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Reads and reauthenticates stored blocks, optionally acquiring content that a peer requests.</summary>
    internal sealed class LocalBlockReader
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The content this node serves.</summary>
        private readonly LocalContentTable _contents;
        /// <summary>The caller-owned content store.</summary>
        private readonly IDHTContentStore _store;
        /// <summary>The optional caller-supplied source of content that is requested but not served locally.</summary>
        private readonly IDHTContentFallback? _contentFallback;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="contents">The content this node serves.</param>
        /// <param name="store">The caller-owned content store.</param>
        /// <param name="contentFallback">The optional caller-supplied source of content that is requested but not served locally.</param>
        internal LocalBlockReader(NodeContext context, LocalContentTable contents, IDHTContentStore store, IDHTContentFallback? contentFallback)
        {
            _context = context;
            _contents = contents;
            _store = store;
            _contentFallback = contentFallback;
        }

        /// <summary>Finds content requested by a peer, first asking the content fallback once when it is not served yet.</summary>
        /// <param name="infoHash">The requested infohash.</param>
        /// <param name="cancellationToken">The bounded request lifetime.</param>
        /// <returns>The content.</returns>
        /// <exception cref="IOException">The content is not available locally, even after the fallback.</exception>
        /// <exception cref="OperationCanceledException">The request lifetime ended.</exception>
        internal async Task<LocalContent> FindServedAsync(string infoHash, CancellationToken cancellationToken)
        {
            var content = _contents.Find(infoHash);
            if (content == null && _contentFallback != null)
            {
                try
                {
                    var acquired = await _contentFallback.TryAcquireAsync(infoHash, cancellationToken).ConfigureAwait(false);
                    _context.Log(LogLevel.Debug, acquired ? "Content fallback made requested content available." : "Content fallback declined a request.");
                }
                catch (Exception exception) when (exception is not OperationCanceledException)
                {
                    _context.Log(LogLevel.Warning, "Content fallback failed: ", exception);
                }
                content = _contents.Find(infoHash);
            }
            return content ?? throw new IOException("The requested content is not served locally.");
        }

        /// <summary>
        /// Reads and reauthenticates a stored block before serving it. A block the store lost or altered is no longer offered to
        /// other nodes.
        /// </summary>
        /// <param name="content">The served content.</param>
        /// <param name="index">The requested block index.</param>
        /// <param name="cancellationToken">The storage lifetime.</param>
        /// <returns>The raw block.</returns>
        /// <exception cref="IOException">The block is not held yet, or the store no longer holds it.</exception>
        /// <exception cref="InvalidDataException">The index is outside the content, or the stored block no longer matches its leaf.</exception>
        /// <exception cref="OperationCanceledException">The storage lifetime ended.</exception>
        internal async Task<ReadOnlyMemory<byte>> ReadBlockAsync(LocalContent content, int index, CancellationToken cancellationToken)
        {
            var leafId = content.FindHeld(index) ?? throw new IOException("The content block is not held locally.");
            var stored = await _store.GetAsync(leafId, cancellationToken).ConfigureAwait(false);
            if (!stored.HasValue)
            {
                content.MarkMissing(index);
                _context.Log(LogLevel.Debug, "The content store no longer holds a served block.");
                throw new IOException("The content block is no longer available in storage.");
            }
            try
            {
                content.VerifyStored(index, stored.Value.Span);
            }
            catch (InvalidDataException exception)
            {
                content.MarkMissing(index);
                _context.Log(LogLevel.Warning, "The content store returned an altered block: ", exception);
                throw;
            }
            return stored.Value;
        }
    }
}
