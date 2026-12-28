using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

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
        /// <summary>The announcement of served content.</summary>
        private readonly ContentAnnouncer _announcer;
        /// <summary>The way to the swarm.</summary>
        private readonly SwarmLink _swarm;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="contents">The content this node serves.</param>
        /// <param name="announcer">The announcement of served content.</param>
        /// <param name="swarm">The way to the swarm.</param>
        internal ContentDownloader(PeerLink link, LocalContentTable contents, ContentAnnouncer announcer, SwarmLink swarm)
        {
            _context = link.Context;
            _contact = link.Contact;
            _contents = contents;
            _announcer = announcer;
            _swarm = swarm;
        }

        /// <inheritdoc cref="MajDHTNode.DownloadAsync(string, Stream, CancellationToken)" />
        internal async Task<DHTManifest> DownloadAsync(string infoHash, Stream destination, CancellationToken cancellationToken)
        {
            Crypto.ParseHash(infoHash);
            BlockDestination.Check(destination);
            using var cancellation = _context.OperationCancellation(cancellationToken);
            var manifest = _contents.Find(infoHash)?.Manifest;
            ManifestSearch? search = null;
            if (manifest == null)
            {
                var found = await _swarm.Discovery.LookupAsync(FindMode.Peers, infoHash, cancellation.Token).ConfigureAwait(false);
                search = await _swarm.Swarm.FindManifestAsync(infoHash, found.Peers, cancellation.Token).ConfigureAwait(false);
                manifest = search.Manifest ?? throw new IOException("No peer that serves the content is currently reachable through the DHT.");
            }
            if (manifest.Length > _context.Options.MaxFileSize || manifest.BlockCount > _context.Options.MaxLocalLeaves)
            {
                throw new InvalidDataException("The content exceeds configured resource limits.");
            }
            var content = _contents.StartDownload(manifest);
            var succeeded = false;
            try
            {
                using var download = new SwarmDownload(_swarm, content, new BlockDestination(destination, manifest), cancellation.Token);
                if (search != null)
                {
                    download.AddPeers(search);
                }
                await RunAsync(download, content, cancellation).ConfigureAwait(false);
                succeeded = true;
            }
            finally
            {
                _contents.EndDownload(content, succeeded);
            }
            _context.Log(LogLevel.Information, "Content download and full verification completed.");
            return manifest;
        }

        /// <summary>Runs a prepared download and announces this node to the swarm meanwhile, so that others can ask it for blocks.</summary>
        /// <param name="download">The download.</param>
        /// <param name="content">The local content that gains the blocks.</param>
        /// <param name="cancellation">The lifetime of the operation, cancelled if the download fails.</param>
        /// <returns>Completion after the last block was written and this node was announced.</returns>
        /// <exception cref="IOException">No peer supplied a missing block in time, or the store or destination failed.</exception>
        /// <exception cref="OperationCanceledException">The download was cancelled.</exception>
        private async Task RunAsync(SwarmDownload download, LocalContent content, CancellationTokenSource cancellation)
        {
            var held = content.CopyHeld();
            if (held.HeldCount > 0)
            {
                download.AddLocal(new DHTPeer(_contact.LocalContact, Array.Empty<DHTEndpoint>()), held);
            }
            var announcement = _announcer.AnnounceAsync(content.Manifest.InfoHash, publication: true, cancellation.Token);
            try
            {
                // A store and a destination in memory never suspend the download, which must not block the caller for its duration.
                await Task.Run(download.RunAsync).ConfigureAwait(false);
            }
            catch
            {
                cancellation.Cancel();
                TaskObserver.ObserveFault(announcement);
                throw;
            }
            await announcement.ConfigureAwait(false);
        }
    }
}
