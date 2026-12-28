using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork
{
    public sealed partial class MajDHTNode
    {
        /// <summary>Reads a caller-owned stream, signs its manifest and announces it to nearby DHT nodes.</summary>
        /// <param name="name">The case-sensitive name in this identity's key namespace.</param>
        /// <param name="source">A readable stream positioned at the beginning of the intended content; remains open.</param>
        /// <param name="revision">A positive revision strictly greater than any locally observed revision of this key.</param>
        /// <param name="cancellationToken">Cancels reading, storing and announcing content.</param>
        /// <returns>The signed publication; it remains locally usable if no remote replicas are reachable.</returns>
        /// <exception cref="ArgumentException">The name, source, revision or content size is invalid.</exception>
        /// <exception cref="IOException">Storage or metadata quotas prevent publication.</exception>
        /// <exception cref="OperationCanceledException">Publication was cancelled.</exception>
        public Task<DHTRecord> PublishAsync(string name, Stream source, long revision = 1, CancellationToken cancellationToken = default)
        {
            return _publisher.PublishAsync(name, source, revision, cancellationToken);
        }

        /// <summary>
        /// Signs and announces a manifest for content whose blocks are already in the content store, from its precomputed
        /// Merkle leaves, whole-file hash and length, without reading the content. Use it to renew or re-sign the
        /// publications of many files after a restart when the application persisted each file's leaves and hash next to a
        /// content store that keeps the blocks, for example on disk. The hash and leaves are signed as given: a wrong hash
        /// fails every download of the key at its final verification, and a missing or altered block is not detected here
        /// but fails the later requests for that block.
        /// </summary>
        /// <param name="name">The case-sensitive name in this identity's key namespace.</param>
        /// <param name="leaves">
        /// The contiguous 32-byte leaf digests of every block in block order at the configured block size, as
        /// <see cref="MerkleTree.AppendLeaf"/> produces them; the buffer is copied and never retained.
        /// </param>
        /// <param name="fileHash">The lowercase SHA-256 of the complete content.</param>
        /// <param name="length">The complete content length in bytes.</param>
        /// <param name="revision">A positive revision strictly greater than any locally observed revision of this key.</param>
        /// <param name="cancellationToken">Cancels registering and announcing content.</param>
        /// <returns>The signed publication; it remains locally usable if no remote replicas are reachable.</returns>
        /// <exception cref="ArgumentException">
        /// The name, revision or hash is invalid, the length exceeds the configured file limit, or the leaves are malformed,
        /// exceed the local leaf quota or do not cover the length at the configured block size.
        /// </exception>
        /// <exception cref="InvalidOperationException">The local Provide capability is disabled.</exception>
        /// <exception cref="IOException">Metadata quotas prevent publication.</exception>
        /// <exception cref="OperationCanceledException">Publication was cancelled.</exception>
        public Task<DHTRecord> PublishAsync(string name, ReadOnlyMemory<byte> leaves, string fileHash, long length, long revision = 1,
            CancellationToken cancellationToken = default)
        {
            return _publisher.PublishAsync(name, leaves, fileHash, length, revision, cancellationToken);
        }

        /// <summary>Publishes another key for already available content without reading or copying the file.</summary>
        /// <param name="name">The new or updated name in this identity's namespace.</param>
        /// <param name="content">A manifest whose exact block geometry is registered locally.</param>
        /// <param name="revision">The new key revision.</param>
        /// <param name="cancellationToken">Cancels announcement.</param>
        /// <returns>The new signed key binding pointing to the same whole-file hash.</returns>
        /// <exception cref="ArgumentException">The revision is invalid or the content is unavailable.</exception>
        /// <exception cref="IOException">The local record quota is full.</exception>
        /// <exception cref="OperationCanceledException">Publication was cancelled.</exception>
        public Task<DHTRecord> PublishAliasAsync(string name, DHTRecord content, long revision = 1, CancellationToken cancellationToken = default)
        {
            return _publisher.PublishAliasAsync(name, content, revision, cancellationToken);
        }

        /// <summary>
        /// Reannounces an unexpired signed record for locally registered content, or replicates any publisher's withdrawal.
        /// </summary>
        /// <param name="record">The existing signed publication or withdrawal; its revision and expiry are preserved.</param>
        /// <param name="cancellationToken">Cancels announcement.</param>
        /// <returns>The number of remote nodes accepting a replica.</returns>
        /// <exception cref="ArgumentException">The content is not registered locally.</exception>
        /// <exception cref="InvalidDataException">The record is expired or below a retained revision.</exception>
        /// <exception cref="OperationCanceledException">Announcement was cancelled.</exception>
        public Task<int> AnnounceAsync(DHTRecord record, CancellationToken cancellationToken = default)
        {
            return _publisher.AnnounceAsync(record, cancellationToken);
        }

        /// <summary>
        /// Serves locally available content under an existing signed publication, typically another publisher's: reads the
        /// stream into the content store, verifies it against the signed length, Merkle root and complete-file hash, registers
        /// it and announces this node as a provider. Use it to resume serving files that outlived the process, for example a
        /// replica's cache directory, without downloading them again.
        /// </summary>
        /// <param name="record">The publisher-signed, unexpired content manifest.</param>
        /// <param name="source">A readable stream positioned at the beginning of the content; remains open.</param>
        /// <param name="cancellationToken">Cancels reading, storing and announcing content.</param>
        /// <returns>The number of remote nodes accepting this node's provider announcement.</returns>
        /// <remarks>Blocks of rejected content may remain in the caller-owned content store.</remarks>
        /// <exception cref="ArgumentNullException">The record is null.</exception>
        /// <exception cref="ArgumentException">The record is a withdrawal or the source is not readable.</exception>
        /// <exception cref="InvalidOperationException">The local Provide capability is disabled.</exception>
        /// <exception cref="InvalidDataException">
        /// The record is expired, exceeds configured limits or is below a retained revision, or the content differs from it.
        /// </exception>
        /// <exception cref="IOException">Storage or metadata quotas prevent registration.</exception>
        /// <exception cref="OperationCanceledException">The import was cancelled.</exception>
        public Task<int> ImportContentAsync(DHTRecord record, Stream source, CancellationToken cancellationToken = default)
        {
            return _publisher.ImportContentAsync(record, source, cancellationToken);
        }

        /// <summary>
        /// Serves locally available content under an existing signed publication, of this node or any publisher, from the
        /// precomputed Merkle leaves of its blocks without reading the content: builds the tree from the leaves, checks it
        /// against the signed block count and Merkle root, registers it and announces this node as a provider. Use it to
        /// resume serving many files after a restart when the application persisted each file's leaves next to a content
        /// store that keeps the blocks, for example on disk. The blocks must already be in the content store under their
        /// leaf identifiers: a missing or altered block is not detected here but fails the later requests for that block.
        /// </summary>
        /// <param name="record">The publisher-signed, unexpired content manifest.</param>
        /// <param name="leaves">
        /// The contiguous 32-byte leaf digests of every block in block order, as <see cref="MerkleTree.AppendLeaf"/>
        /// produces them; the buffer is copied and never retained.
        /// </param>
        /// <param name="cancellationToken">Cancels announcing content.</param>
        /// <returns>The number of remote nodes accepting this node's provider announcement.</returns>
        /// <exception cref="ArgumentNullException">The record is null.</exception>
        /// <exception cref="ArgumentException">The record is a withdrawal, or the leaves are empty or not whole 32-byte digests.</exception>
        /// <exception cref="InvalidOperationException">The local Provide capability is disabled.</exception>
        /// <exception cref="InvalidDataException">
        /// The record is expired, exceeds configured limits or is below a retained revision, or the leaves differ from its
        /// block count or Merkle root.
        /// </exception>
        /// <exception cref="IOException">The metadata quota prevents registration.</exception>
        /// <exception cref="OperationCanceledException">The import was cancelled.</exception>
        public Task<int> ImportContentAsync(DHTRecord record, ReadOnlyMemory<byte> leaves, CancellationToken cancellationToken = default)
        {
            return _publisher.ImportContentAsync(record, leaves, cancellationToken);
        }

        /// <summary>Resolves a key and downloads its fully verified file to a caller-owned stream.</summary>
        /// <param name="key">The trusted publisher-scoped key.</param>
        /// <param name="destination">A writable stream; remains open and may contain partial bytes on failure.</param>
        /// <param name="expectedFileHash">An optional independently trusted SHA-256 pin.</param>
        /// <param name="cancellationToken">Cancels discovery, downloading and storage.</param>
        /// <returns>The authenticated manifest after all blocks and the whole-file hash match.</returns>
        /// <exception cref="FileNotFoundException">No publication could be found, or the publisher withdrew the key.</exception>
        /// <exception cref="InvalidDataException">The trusted hash or content verification failed.</exception>
        /// <exception cref="IOException">No usable provider or writable destination is available.</exception>
        /// <exception cref="OperationCanceledException">Download was cancelled.</exception>
        public async Task<DHTRecord> DownloadAsync(DHTKey key, Stream destination, string? expectedFileHash = null, CancellationToken cancellationToken = default)
        {
            RequireDownloader();
            var record = await _discovery.ResolveAsync(key, cancellationToken).ConfigureAwait(false);
            if (record == null)
            {
                throw new FileNotFoundException("No reachable signed publication exists for the requested key.");
            }
            if (record.IsWithdrawn)
            {
                throw new FileNotFoundException("The publisher withdrew the requested key.");
            }
            return await DownloadAsync(record, destination, expectedFileHash, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Downloads verified blocks concurrently from the discovered providers, preferring providers with lower packet loss,
        /// and checks the complete SHA-256 digest.
        /// </summary>
        /// <param name="record">The verified, unexpired publisher manifest.</param>
        /// <param name="destination">A writable stream; use application-managed staging when atomic publication is required.</param>
        /// <param name="expectedFileHash">An optional independent complete-file hash pin.</param>
        /// <param name="cancellationToken">Cancels the complete operation.</param>
        /// <returns>The manifest after complete verification and optional provider announcement.</returns>
        /// <exception cref="InvalidOperationException">The local Download capability is disabled.</exception>
        /// <exception cref="ArgumentException">The record is a withdrawal or the destination is not writable.</exception>
        /// <exception cref="InvalidDataException">Manifest, block, Merkle or whole-file verification failed.</exception>
        /// <exception cref="IOException">No provider supplied a valid block or a stream/store operation failed.</exception>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        public async Task<DHTRecord> DownloadAsync(DHTRecord record, Stream destination, string? expectedFileHash = null, CancellationToken cancellationToken = default)
        {
            RequireDownloader();
            if (record == null || destination == null || !destination.CanWrite || record.IsWithdrawn)
            {
                throw new ArgumentException("A signed content manifest, not a withdrawal, and a writable destination are required.");
            }
            if (record.IsExpired || record.Length > _context.Options.MaxFileSize || record.BlockCount > _context.Options.MaxLocalLeaves)
            {
                throw new InvalidDataException("The manifest is expired or exceeds configured resource limits.");
            }
            if (expectedFileHash != null)
            {
                Crypto.ParseHash(expectedFileHash);
                if (expectedFileHash != record.FileHash)
                {
                    throw new InvalidDataException("The signed manifest differs from the independently trusted file hash.");
                }
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            var providers = new List<DHTPeer>(await _discovery.FindProvidersAsync(record.FileHash, cancellation.Token).ConfigureAwait(false));
            lock (_context.Gate)
            {
                if (_index.HasContentLocked(record) && !providers.Exists(peer => peer.NodeId == NodeId))
                {
                    providers.Insert(0, new DHTPeer(_contact.CurrentLocked, Array.Empty<DHTEndpoint>()));
                }
            }
            if (providers.Count == 0)
            {
                throw new IOException("No content provider is currently reachable through the DHT.");
            }
            using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            using var leaves = new Wire();
            using (var download = new BlockDownload(this, record, providers, destination, digest, leaves, cancellation.Token))
            {
                await download.RunAsync().ConfigureAwait(false);
            }
            if (Crypto.Hex(digest.GetHashAndReset()) != record.FileHash)
            {
                throw new InvalidDataException("Complete file SHA-256 verification failed.");
            }
            _index.RegisterContent(record, new MerkleTree(leaves.WrittenSpan));
            if ((_context.Options.Capabilities & DHTCapabilities.Provide) != 0)
            {
                await _replicator.AnnounceRecordAsync(record, publication: true, cancellation.Token).ConfigureAwait(false);
            }
            _context.Log(LogLevel.Information, "Content download and full verification completed.");
            return record;
        }

        /// <summary>Downloads and authenticates one block directly or through a chosen Forwarder.</summary>
        /// <param name="record">The trusted signed manifest.</param>
        /// <param name="provider">The final content provider at the endpoints observed for it.</param>
        /// <param name="index">The zero-based block index.</param>
        /// <param name="forwarder">An optional Forwarder; null permits direct access with automatic assisted fallback.</param>
        /// <param name="cancellationToken">Cancels transfer.</param>
        /// <returns>The raw block after exact length, position and Merkle authentication.</returns>
        /// <exception cref="InvalidOperationException">A remote transfer was requested with the local Download capability disabled.</exception>
        /// <exception cref="ArgumentException">The record is a withdrawal.</exception>
        /// <exception cref="ArgumentOutOfRangeException">The index is outside the signed file.</exception>
        /// <exception cref="InvalidDataException">The manifest or returned block is invalid.</exception>
        /// <exception cref="IOException">The provider or Forwarder is unavailable.</exception>
        /// <exception cref="OperationCanceledException">Transfer was cancelled.</exception>
        public async Task<ReadOnlyMemory<byte>> ReadBlockAsync(DHTRecord record, DHTPeer provider, int index, DHTPeer? forwarder = null,
            CancellationToken cancellationToken = default)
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
            if (provider.NodeId != NodeId)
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
        private async Task<OwnedMemory> ReadBlockCoreAsync(DHTRecord record, DHTPeer provider, int index, DHTPeer? forwarder,
            CancellationToken cancellationToken)
        {
            if (provider.NodeId == NodeId && forwarder == null)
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

        /// <inheritdoc cref="RecordReplicator.Replications" />
        internal ReplicationGate Replications => _replicator.Replications;

        /// <summary>Enforces the local download capability for content transfers.</summary>
        /// <exception cref="InvalidOperationException">Downloading is disabled.</exception>
        private void RequireDownloader()
        {
            if ((_context.Options.Capabilities & DHTCapabilities.Download) == 0)
            {
                throw new InvalidOperationException("Download capability is required for content transfers.");
            }
        }
    }
}
