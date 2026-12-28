using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Publishes, imports and withdraws content of this node.</summary>
    internal sealed class ContentPublisher
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed records, provider claims and local content trees.</summary>
        private readonly ContentIndex _index;
        /// <summary>The bootstrap and iterative lookups.</summary>
        private readonly PeerDiscovery _discovery;
        /// <summary>The replication of signed records to the nodes nearest their keys.</summary>
        private readonly RecordReplicator _replicator;
        /// <summary>The caller-owned content store.</summary>
        private readonly IDHTContentStore _store;
        /// <summary>Serializes local publication revisions and tree registration.</summary>
        private readonly SemaphoreSlim _publishing = new SemaphoreSlim(1, 1);

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="index">The signed records, provider claims and local content trees.</param>
        /// <param name="discovery">The bootstrap and iterative lookups.</param>
        /// <param name="replicator">The replication of signed records to the nodes nearest their keys.</param>
        /// <param name="store">The caller-owned content store.</param>
        internal ContentPublisher(NodeContext context, ContentIndex index, PeerDiscovery discovery,
            RecordReplicator replicator, IDHTContentStore store)
        {
            _context = context;
            _index = index;
            _discovery = discovery;
            _replicator = replicator;
            _store = store;
        }

        /// <inheritdoc cref="MajDHTNode.PublishAsync(string, Stream, long, CancellationToken)" />
        internal async Task<DHTRecord> PublishAsync(string name, Stream source, long revision, CancellationToken cancellationToken)
        {
            if (source == null || !source.CanRead)
            {
                throw new ArgumentException("A readable source stream is required.", nameof(source));
            }
            _replicator.RequireProvider();
            using var cancellation = _context.OperationCancellation(cancellationToken);
            // A stale revision fails before the stream is read; the check is repeated when the signed record is registered.
            _index.ValidateRevision(name, revision);
            // Reading, hashing and storing run outside the publication gate, so several publications proceed at once.
            MerkleTree tree;
            (string FileHash, long Length)? content;
            using (var leaves = new Wire())
            {
                content = await StoreContentAsync(source, _context.Options.BlockSize, _context.Options.MaxFileSize, leaves, cancellation.Token)
                    .ConfigureAwait(false);
                if (content == null)
                {
                    throw new ArgumentException("Content exceeds the configured file or Merkle metadata limit.", nameof(source));
                }
                tree = new MerkleTree(leaves.WrittenSpan);
            }
            var record = DHTRecord.Create(_context.Identity, name, content.Value.FileHash, tree.Root,
                content.Value.Length, _context.Options.BlockSize, revision, DateTimeOffset.UtcNow.Add(_context.Options.RecordLifetime));
            await RegisterPublicationAsync(record, tree, cancellation.Token).ConfigureAwait(false);
            await _replicator.AnnounceRecordAsync(record, publication: true, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Content publication completed.");
            return record;
        }

        /// <inheritdoc cref="MajDHTNode.PublishAsync(string, ReadOnlyMemory{byte}, string, long, long, CancellationToken)" />
        internal async Task<DHTRecord> PublishAsync(string name, ReadOnlyMemory<byte> leaves, string fileHash, long length, long revision,
            CancellationToken cancellationToken)
        {
            Crypto.ParseHash(fileHash);
            var blockCount = CountLeaves(leaves);
            if (length < 0 || length > _context.Options.MaxFileSize || blockCount > _context.Options.MaxLocalLeaves
                || blockCount != Math.Max(1L, (length + _context.Options.BlockSize - 1) / _context.Options.BlockSize))
            {
                throw new ArgumentException("The leaves do not describe content of this length within the configured limits.", nameof(leaves));
            }
            _replicator.RequireProvider();
            using var cancellation = _context.OperationCancellation(cancellationToken);
            _index.ValidateRevision(name, revision);
            var tree = new MerkleTree(leaves.Span);
            var record = DHTRecord.Create(_context.Identity, name, fileHash, tree.Root, length, _context.Options.BlockSize, revision,
                DateTimeOffset.UtcNow.Add(_context.Options.RecordLifetime));
            await RegisterPublicationAsync(record, tree, cancellation.Token).ConfigureAwait(false);
            await _replicator.AnnounceRecordAsync(record, publication: true, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Content publication from precomputed leaves completed.");
            return record;
        }

        /// <inheritdoc cref="MajDHTNode.PublishAliasAsync(string, DHTRecord, long, CancellationToken)" />
        internal async Task<DHTRecord> PublishAliasAsync(string name, DHTRecord content, long revision, CancellationToken cancellationToken)
        {
            if (content == null)
            {
                throw new ArgumentNullException(nameof(content));
            }
            _replicator.RequireProvider();
            using var cancellation = _context.OperationCancellation(cancellationToken);
            _index.ValidateRevision(name, revision);
            var tree = _index.FindLocalTree(content);
            if (tree == null)
            {
                throw new ArgumentException("The specified content geometry is not registered locally.", nameof(content));
            }
            var record = DHTRecord.Create(_context.Identity, name, content.FileHash, content.MerkleRoot, content.Length,
                content.BlockSize, revision, DateTimeOffset.UtcNow.Add(_context.Options.RecordLifetime));
            await RegisterPublicationAsync(record, tree, cancellation.Token).ConfigureAwait(false);
            await _replicator.AnnounceRecordAsync(record, publication: true, cancellation.Token).ConfigureAwait(false);
            return record;
        }

        /// <inheritdoc cref="MajDHTNode.AnnounceAsync(DHTRecord, CancellationToken)" />
        internal async Task<int> AnnounceAsync(DHTRecord record, CancellationToken cancellationToken)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }
            if (record.IsWithdrawn)
            {
                using var withdrawal = _context.OperationCancellation(cancellationToken);
                _index.CacheRecord(record, null);
                return await _replicator.AnnounceWithdrawalAsync(record, null, publication: true, withdrawal.Token).ConfigureAwait(false);
            }
            _replicator.RequireProvider();
            using var cancellation = _context.OperationCancellation(cancellationToken);
            var tree = _index.FindLocalTree(record);
            if (tree == null)
            {
                throw new ArgumentException("Content is not registered locally.", nameof(record));
            }
            _index.RegisterContent(record, tree);
            return await _replicator.AnnounceRecordAsync(record, publication: true, cancellation.Token).ConfigureAwait(false);
        }

        /// <inheritdoc cref="MajDHTNode.ImportContentAsync(DHTRecord, Stream, CancellationToken)" />
        internal async Task<int> ImportContentAsync(DHTRecord record, Stream source, CancellationToken cancellationToken)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }
            if (source == null || !source.CanRead || record.IsWithdrawn)
            {
                throw new ArgumentException("A signed content manifest, not a withdrawal, and a readable source are required.");
            }
            _replicator.RequireProvider();
            if (record.IsExpired || record.Length > _context.Options.MaxFileSize || record.BlockCount > _context.Options.MaxLocalLeaves)
            {
                throw new InvalidDataException("The manifest is expired or exceeds configured resource limits.");
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            using var leaves = new Wire();
            var content = await StoreContentAsync(source, record.BlockSize, record.Length, leaves, cancellation.Token).ConfigureAwait(false);
            if (content == null || content.Value.Length != record.Length || content.Value.FileHash != record.FileHash)
            {
                throw new InvalidDataException("The local content differs from the signed manifest.");
            }
            _index.RegisterContent(record, new MerkleTree(leaves.WrittenSpan));
            var replicas = await _replicator.AnnounceRecordAsync(record, publication: true, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Local content import completed.");
            return replicas;
        }

        /// <inheritdoc cref="MajDHTNode.ImportContentAsync(DHTRecord, ReadOnlyMemory{byte}, CancellationToken)" />
        internal async Task<int> ImportContentAsync(DHTRecord record, ReadOnlyMemory<byte> leaves, CancellationToken cancellationToken)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }
            if (record.IsWithdrawn)
            {
                throw new ArgumentException("A signed content manifest, not a withdrawal, is required.", nameof(record));
            }
            var blockCount = CountLeaves(leaves);
            _replicator.RequireProvider();
            if (record.IsExpired || record.Length > _context.Options.MaxFileSize || record.BlockCount > _context.Options.MaxLocalLeaves)
            {
                throw new InvalidDataException("The manifest is expired or exceeds configured resource limits.");
            }
            if (blockCount != record.BlockCount)
            {
                throw new InvalidDataException("The leaf count differs from the signed block count.");
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            _index.RegisterContent(record, new MerkleTree(leaves.Span));
            var replicas = await _replicator.AnnounceRecordAsync(record, publication: true, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Local content import from precomputed leaves completed.");
            return replicas;
        }

        /// <inheritdoc cref="MajDHTNode.UnpublishAsync(string, long, CancellationToken)" />
        internal async Task<DHTRecord> UnpublishAsync(string name, long revision, CancellationToken cancellationToken)
        {
            var key = new DHTKey(_context.NodeId, name);
            if (revision < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(revision));
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            var remote = await _discovery.ResolveAsync(key, cancellation.Token).ConfigureAwait(false);
            DHTRecord withdrawal;
            DHTRecord? withdrawn;
            await _publishing.WaitAsync(cancellation.Token).ConfigureAwait(false);
            try
            {
                withdrawn = Latest(_index.FindRetainedRecord(key.ToString()), remote);
                var floor = withdrawn?.Revision ?? 0;
                if (revision == 0)
                {
                    revision = floor + 1;
                }
                else if (revision <= floor)
                {
                    throw new ArgumentException("A withdrawal revision must exceed every known revision of the key.", nameof(revision));
                }
                // The withdrawal must outlive every signed publication it supersedes, or an old copy could be reannounced.
                var now = DateTimeOffset.UtcNow;
                var expiresAt = now.Add(_context.Options.RecordLifetime);
                if (withdrawn != null && withdrawn.ExpiresAt > expiresAt)
                {
                    expiresAt = withdrawn.ExpiresAt;
                }
                var limit = now.AddDays(7).AddMinutes(-1);
                withdrawal = DHTRecord.CreateWithdrawal(_context.Identity, name, revision, expiresAt < limit ? expiresAt : limit);
                _index.CacheRecord(withdrawal, null);
            }
            finally
            {
                _publishing.Release();
            }
            var fileHash = withdrawn != null && !withdrawn.IsWithdrawn ? withdrawn.FileHash : null;
            var replicas = await _replicator.AnnounceWithdrawalAsync(withdrawal, fileHash, publication: true, cancellation.Token).ConfigureAwait(false);
            _context.Log(replicas == 0 ? LogLevel.Warning : LogLevel.Information,
                replicas == 0 ? "Withdrawal is effective locally; no remote replica accepted it." : "Publication withdrawn.");
            return withdrawal;
        }

        /// <inheritdoc cref="MajDHTNode.StopProviding(string)" />
        internal bool StopProviding(string fileHash)
        {
            Crypto.ParseHash(fileHash);
            _context.EnsureRunning();
            var removed = _index.RemoveLocalFile(fileHash);
            if (removed)
            {
                _context.Log(LogLevel.Information, "Stopped providing a file.");
            }
            return removed;
        }

        /// <summary>
        /// Registers a newly signed local publication while its revision still advances the key, holding the publication
        /// gate so concurrent publications and withdrawals of one key cannot interleave between the check and the registration.
        /// </summary>
        /// <param name="record">The signed publication.</param>
        /// <param name="tree">The verified tree of its content.</param>
        /// <param name="cancellationToken">Cancels waiting for the publication gate.</param>
        /// <returns>Completion after registration.</returns>
        /// <exception cref="ArgumentException">Another publication or withdrawal advanced the key revision meanwhile.</exception>
        /// <exception cref="IOException">The metadata or record quota is exhausted.</exception>
        /// <exception cref="OperationCanceledException">Registration was cancelled.</exception>
        private async Task RegisterPublicationAsync(DHTRecord record, MerkleTree tree, CancellationToken cancellationToken)
        {
            await _publishing.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                _index.ValidateRevision(record.Key.Name, record.Revision);
                _index.RegisterContent(record, tree);
            }
            finally
            {
                _publishing.Release();
            }
        }

        /// <summary>Reads a stream into blocks of one geometry, storing every block and appending its Merkle leaf.</summary>
        /// <param name="source">The readable content stream.</param>
        /// <param name="blockSize">The block size of the content geometry.</param>
        /// <param name="maxLength">The maximum accepted content length in bytes.</param>
        /// <param name="leaves">Receives the contiguous leaf digests in block order.</param>
        /// <param name="cancellationToken">Cancels reading and storing.</param>
        /// <returns>The complete-file SHA-256 and length, or null when the content exceeds the length or Merkle metadata limit.</returns>
        /// <exception cref="IOException">The stream or content store failed.</exception>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        private async Task<(string FileHash, long Length)?> StoreContentAsync(Stream source, int blockSize, long maxLength, Wire leaves,
            CancellationToken cancellationToken)
        {
            using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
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
                if (length + count > maxLength || (leaves.Length / 32) >= _context.Options.MaxLocalLeaves)
                {
                    return null;
                }
                digest.AppendData(buffer.Span.Slice(0, count));
                length += count;
                var leafId = MerkleTree.AppendLeaf(leaves, buffer.Span.Slice(0, count));
                await _store.PutAsync(leafId, buffer.Slice(0, count), cancellationToken).ConfigureAwait(false);
                if (count < buffer.Length)
                {
                    break;
                }
            }
            return (Crypto.Hex(digest.GetHashAndReset()), length);
        }

        /// <summary>Counts the leaves of a caller-supplied contiguous leaf buffer before a tree is built from it.</summary>
        /// <param name="leaves">The concatenated 32-byte leaf digests in block order.</param>
        /// <returns>The number of complete leaves, at least one.</returns>
        /// <exception cref="ArgumentException">The buffer is empty or not a whole number of 32-byte digests.</exception>
        private static int CountLeaves(ReadOnlyMemory<byte> leaves)
        {
            if (leaves.Length == 0 || (leaves.Length % 32) != 0)
            {
                throw new ArgumentException("Expected contiguous 32-byte Merkle leaves.", nameof(leaves));
            }
            return leaves.Length / 32;
        }

        /// <summary>Selects the higher revision of two optional records.</summary>
        /// <param name="first">The first record, or null.</param>
        /// <param name="second">The second record, or null.</param>
        /// <returns>The record with the higher revision, or null when both are null.</returns>
        private static DHTRecord? Latest(DHTRecord? first, DHTRecord? second)
        {
            if (first == null)
            {
                return second;
            }
            if (second == null)
            {
                return first;
            }
            return second.Revision > first.Revision ? second : first;
        }
    }
}
