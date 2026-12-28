using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Downloads complete files from the providers found for them and verifies every block and the whole file.</summary>
    internal sealed class ContentDownloader
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The signed records, provider claims and local content trees.</summary>
        private readonly ContentIndex _index;
        /// <summary>The bootstrap and iterative lookups.</summary>
        private readonly PeerDiscovery _discovery;
        /// <summary>The replication of signed records to the nodes nearest their keys.</summary>
        private readonly RecordReplicator _replicator;
        /// <summary>The authenticated block transfers.</summary>
        private readonly BlockDownloader _downloads;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="index">The signed records, provider claims and local content trees.</param>
        /// <param name="discovery">The bootstrap and iterative lookups.</param>
        /// <param name="replicator">The replication of signed records to the nodes nearest their keys.</param>
        /// <param name="downloads">The authenticated block transfers.</param>
        internal ContentDownloader(PeerLink link, ContentIndex index, PeerDiscovery discovery,
            RecordReplicator replicator, BlockDownloader downloads)
        {
            _context = link.Context;
            _contact = link.Contact;
            _index = index;
            _discovery = discovery;
            _replicator = replicator;
            _downloads = downloads;
        }

        /// <inheritdoc cref="MajDHTNode.DownloadAsync(DHTKey, Stream, string, CancellationToken)" />
        internal async Task<DHTRecord> DownloadAsync(DHTKey key, Stream destination, string? expectedFileHash, CancellationToken cancellationToken)
        {
            _downloads.RequireDownloader();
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

        /// <inheritdoc cref="MajDHTNode.DownloadAsync(DHTRecord, Stream, string, CancellationToken)" />
        internal async Task<DHTRecord> DownloadAsync(DHTRecord record, Stream destination, string? expectedFileHash, CancellationToken cancellationToken)
        {
            _downloads.RequireDownloader();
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
                if (_index.HasContentLocked(record) && !providers.Exists(peer => peer.NodeId == _context.NodeId))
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
            using (var download = new BlockDownload(_downloads, record, providers, destination, digest, leaves, cancellation.Token))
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
    }
}
