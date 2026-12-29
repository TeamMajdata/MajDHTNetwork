using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Makes local content available to the network and withdraws it again.</summary>
    internal sealed class ContentPublisher
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The content this node serves.</summary>
        private readonly LocalContentTable _contents;
        /// <summary>The announcement of served content.</summary>
        private readonly ContentAnnouncer _announcer;
        /// <summary>The caller-owned content store.</summary>
        private readonly IDHTContentStore _store;
        /// <summary>The messages that this node left a swarm.</summary>
        private readonly SwarmDeparture _departure;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="contents">The content this node serves.</param>
        /// <param name="announcer">The announcement of served content.</param>
        /// <param name="store">The caller-owned content store.</param>
        /// <param name="departure">The messages that this node left a swarm.</param>
        internal ContentPublisher(NodeContext context, LocalContentTable contents, ContentAnnouncer announcer, IDHTContentStore store,
            SwarmDeparture departure)
        {
            _context = context;
            _contents = contents;
            _announcer = announcer;
            _store = store;
            _departure = departure;
        }

        /// <inheritdoc cref="MajDHTNode.PublishAsync(Stream, CancellationToken)" />
        internal async Task<DHTManifest> PublishAsync(Stream source, CancellationToken cancellationToken)
        {
            if (source == null || !source.CanRead)
            {
                throw new ArgumentException("A readable source stream is required.", nameof(source));
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            using var leaves = new Wire();
            var blockSize = _context.Options.BlockSize;
            var length = await StoreContentAsync(source, blockSize, _context.Options.MaxFileSize, leaves, cancellation.Token).ConfigureAwait(false);
            if (length == null)
            {
                throw new ArgumentException("Content exceeds the configured file or Merkle metadata limit.", nameof(source));
            }
            var tree = new MerkleTree(leaves.WrittenSpan);
            var manifest = new DHTManifest(length.Value, blockSize, tree.Root);
            _contents.Register(manifest, tree);
            await _announcer.AnnounceAsync(manifest.InfoHash, publication: true, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Content publication completed.");
            return manifest;
        }

        /// <inheritdoc cref="MajDHTNode.PublishAsync(DHTManifest, ReadOnlyMemory{byte}, CancellationToken)" />
        internal async Task<int> PublishAsync(DHTManifest manifest, ReadOnlyMemory<byte> leaves, CancellationToken cancellationToken)
        {
            CheckLimits(manifest);
            if (leaves.Length != (long)manifest.BlockCount * Crypto.DigestLength)
            {
                throw new InvalidDataException("The leaf count differs from the block count of the manifest.");
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            _contents.Register(manifest, new MerkleTree(leaves.Span));
            var accepted = await _announcer.AnnounceAsync(manifest.InfoHash, publication: true, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Content publication from precomputed leaves completed.");
            return accepted;
        }

        /// <inheritdoc cref="MajDHTNode.ImportContentAsync(DHTManifest, Stream, CancellationToken)" />
        internal async Task<int> ImportContentAsync(DHTManifest manifest, Stream source, CancellationToken cancellationToken)
        {
            CheckLimits(manifest);
            if (source == null || !source.CanRead)
            {
                throw new ArgumentException("A readable source stream is required.", nameof(source));
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            using var leaves = new Wire();
            var length = await StoreContentAsync(source, manifest.BlockSize, manifest.Length, leaves, cancellation.Token).ConfigureAwait(false);
            if (length != manifest.Length)
            {
                throw new InvalidDataException("The local content differs from the manifest.");
            }
            _contents.Register(manifest, new MerkleTree(leaves.WrittenSpan));
            var accepted = await _announcer.AnnounceAsync(manifest.InfoHash, publication: true, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Local content import completed.");
            return accepted;
        }

        /// <inheritdoc cref="MajDHTNode.AnnounceAsync(string, CancellationToken)" />
        internal async Task<int> AnnounceAsync(string infoHash, CancellationToken cancellationToken)
        {
            Crypto.ParseHash(infoHash);
            using var cancellation = _context.OperationCancellation(cancellationToken);
            if (_contents.Find(infoHash) == null)
            {
                throw new ArgumentException("The content is not served locally.", nameof(infoHash));
            }
            return await _announcer.AnnounceAsync(infoHash, publication: true, cancellation.Token).ConfigureAwait(false);
        }

        /// <inheritdoc cref="MajDHTNode.StopProviding(string)" />
        internal bool StopProviding(string infoHash)
        {
            Crypto.ParseHash(infoHash);
            _context.EnsureRunning();
            var removed = _contents.Remove(infoHash);
            if (removed)
            {
                _departure.Leave(infoHash);
                _context.Log(LogLevel.Information, "Stopped providing content.");
            }
            return removed;
        }

        /// <summary>Checks a caller-supplied manifest against the configured limits before any content is read.</summary>
        /// <param name="manifest">The manifest.</param>
        /// <exception cref="ArgumentNullException">The manifest is null.</exception>
        /// <exception cref="InvalidDataException">The content is longer or has more blocks than this node accepts.</exception>
        private void CheckLimits(DHTManifest manifest)
        {
            if (manifest == null)
            {
                throw new ArgumentNullException(nameof(manifest));
            }
            if (manifest.Length > _context.Options.MaxFileSize || manifest.BlockCount > _context.Options.MaxLocalLeaves)
            {
                throw new InvalidDataException("The manifest exceeds configured resource limits.");
            }
        }

        /// <summary>Reads a stream into blocks of one size, storing every block and appending its Merkle leaf.</summary>
        /// <param name="source">The readable content stream.</param>
        /// <param name="blockSize">The block size.</param>
        /// <param name="maxLength">The maximum accepted content length in bytes.</param>
        /// <param name="leaves">Receives the contiguous leaf digests in block order.</param>
        /// <param name="cancellationToken">Cancels reading and storing.</param>
        /// <returns>The content length, or null when the content exceeds the length or block count limit.</returns>
        /// <exception cref="IOException">The stream or content store failed.</exception>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        private async Task<long?> StoreContentAsync(Stream source, int blockSize, long maxLength, Wire leaves, CancellationToken cancellationToken)
        {
            var maxBlocks = Math.Min(_context.Options.MaxLocalLeaves, DHTManifest.MaxBlocks);
            using var bufferOwner = new PooledBuffer(blockSize);
            var buffer = bufferOwner.Memory;
            long length = 0;
            while (true)
            {
                var count = 0;
                while (count < buffer.Length)
                {
                    var read = await source.ReadAsync(buffer.Slice(count), cancellationToken).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }
                    count += read;
                }
                if (count == 0 && leaves.Length != 0)
                {
                    break;
                }
                if (length + count > maxLength || leaves.Length / Crypto.DigestLength >= maxBlocks)
                {
                    return null;
                }
                length += count;
                var leafId = MerkleTree.AppendLeaf(leaves, buffer.Span.Slice(0, count));
                await _store.PutAsync(leafId, buffer.Slice(0, count), cancellationToken).ConfigureAwait(false);
                if (count < buffer.Length)
                {
                    break;
                }
            }
            return length;
        }
    }
}
