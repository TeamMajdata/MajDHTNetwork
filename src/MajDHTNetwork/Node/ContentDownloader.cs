using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Downloads complete content from the peers of its swarm and verifies every block.</summary>
    internal sealed class ContentDownloader
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed local contact.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The content this node serves.</summary>
        private readonly LocalContentTable _contents;
        /// <summary>The bootstrap and iterative lookups.</summary>
        private readonly PeerDiscovery _discovery;
        /// <summary>The announcement of served content.</summary>
        private readonly ContentAnnouncer _announcer;
        /// <summary>The requests for manifests.</summary>
        private readonly SwarmClient _swarm;
        /// <summary>The authenticated block transfers.</summary>
        private readonly BlockDownloader _downloads;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="contents">The content this node serves.</param>
        /// <param name="discovery">The bootstrap and iterative lookups.</param>
        /// <param name="announcer">The announcement of served content.</param>
        /// <param name="swarm">The requests for manifests.</param>
        /// <param name="downloads">The authenticated block transfers.</param>
        internal ContentDownloader(PeerLink link, LocalContentTable contents, PeerDiscovery discovery, ContentAnnouncer announcer,
            SwarmClient swarm, BlockDownloader downloads)
        {
            _context = link.Context;
            _contact = link.Contact;
            _contents = contents;
            _discovery = discovery;
            _announcer = announcer;
            _swarm = swarm;
            _downloads = downloads;
        }

        /// <inheritdoc cref="MajDHTNode.DownloadAsync(string, Stream, CancellationToken)" />
        internal async Task<DHTManifest> DownloadAsync(string infoHash, Stream destination, CancellationToken cancellationToken)
        {
            Crypto.ParseHash(infoHash);
            if (destination == null || !destination.CanWrite)
            {
                throw new ArgumentException("A writable destination is required.", nameof(destination));
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            var found = await _discovery.LookupAsync(FindMode.Peers, infoHash, cancellation.Token).ConfigureAwait(false);
            var peers = found.Peers;
            var manifest = _contents.Find(infoHash)?.Manifest;
            if (manifest != null)
            {
                peers.Insert(0, new DHTPeer(_contact.LocalContact, Array.Empty<DHTEndpoint>()));
            }
            else
            {
                manifest = await _swarm.GetManifestAsync(infoHash, peers, cancellation.Token).ConfigureAwait(false);
            }
            if (manifest == null)
            {
                throw new IOException("No peer that serves the content is currently reachable through the DHT.");
            }
            if (manifest.Length > _context.Options.MaxFileSize || manifest.BlockCount > _context.Options.MaxLocalLeaves)
            {
                throw new InvalidDataException("The content exceeds configured resource limits.");
            }
            var content = _contents.StartDownload(manifest);
            var succeeded = false;
            try
            {
                using var download = new BlockDownload(_downloads, content, peers, destination, cancellation.Token);
                await download.RunAsync().ConfigureAwait(false);
                succeeded = true;
            }
            finally
            {
                _contents.EndDownload(content, succeeded);
            }
            await _announcer.AnnounceAsync(infoHash, publication: true, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Content download and full verification completed.");
            return manifest;
        }
    }
}
