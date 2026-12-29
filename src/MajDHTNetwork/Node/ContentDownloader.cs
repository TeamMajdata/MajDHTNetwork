using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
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
            await using var download = Start(new DownloadRequest(infoHash, destination), cancellationToken);
            return await download.Completion.ConfigureAwait(false);
        }

        /// <summary>Starts a download in the background.</summary>
        /// <param name="request">What to download.</param>
        /// <param name="cancellationToken">Cancels the download, like disposing it.</param>
        /// <returns>The running download, which the caller disposes.</returns>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        internal DHTDownload Start(DownloadRequest request, CancellationToken cancellationToken)
        {
            _context.EnsureRunning();
            return new DHTDownload(async (download, stop) =>
            {
                using var stopped = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, stop);
                using var cancellation = _context.OperationCancellation(stopped.Token);
                try
                {
                    return await RunAsync(download, request, cancellation).ConfigureAwait(false);
                }
                finally
                {
                    LeaveUnlessServed(request.InfoHash);
                }
            });
        }

        /// <summary>Tells the peers of a swarm that this node does not take part any more, unless it goes on serving the content.</summary>
        /// <param name="infoHash">The infohash of a download that ended.</param>
        private void LeaveUnlessServed(string infoHash)
        {
            if (_contents.Find(infoHash) == null)
            {
                _swarm.Departure.Leave(infoHash);
            }
        }

        /// <summary>Finds the manifest and downloads the content.</summary>
        /// <param name="download">The download to report the progress to.</param>
        /// <param name="request">What to download.</param>
        /// <param name="cancellation">The lifetime of the operation, cancelled if the download fails.</param>
        /// <returns>The manifest after all blocks were verified and written.</returns>
        private async Task<DHTManifest> RunAsync(DHTDownload download, DownloadRequest request, CancellationTokenSource cancellation)
        {
            var manifest = request.Resumed?.Manifest ?? _contents.Find(request.InfoHash)?.Manifest;
            await using var search = manifest == null ? StartSearch(request, cancellation.Token) : null;
            if (search != null)
            {
                await _swarm.Swarm.FindManifestAsync(search, cancellation.Token).ConfigureAwait(false);
                manifest = search.Manifest;
            }
            if (manifest == null)
            {
                throw new IOException("No peer that serves the content is currently reachable.");
            }
            if (manifest.Length > _context.Options.MaxFileSize || manifest.BlockCount > _context.Options.MaxLocalLeaves)
            {
                throw new InvalidDataException("The content exceeds configured resource limits.");
            }
            var content = _contents.StartDownload(manifest);
            var succeeded = false;
            try
            {
                var answered = new AnsweredPeers(request.Resumed?.Endpoints ?? Array.Empty<DHTEndpoint>());
                var progress = new DownloadProgress(content, new BlockDestination(request.Destination, manifest), answered);
                download.Begin(progress);
                await FillAsync(progress, request, search, cancellation).ConfigureAwait(false);
                succeeded = true;
            }
            finally
            {
                _contents.EndDownload(content, succeeded);
            }
            _context.Log(LogLevel.Information, "Content download and full verification completed.");
            return manifest;
        }

        /// <summary>Starts to search the swarm for the manifest.</summary>
        /// <param name="request">What to download.</param>
        /// <param name="cancellationToken">Cancels the lookup of the search.</param>
        /// <returns>The search.</returns>
        private ManifestSearch StartSearch(DownloadRequest request, CancellationToken cancellationToken)
        {
            var question = new HaveRequest(HaveMode.BlocksAndPeers, request.InfoHash);
            return _swarm.Swarm.StartSearch(question, CreateInitialPeers(request), cancellationToken);
        }

        /// <summary>
        /// Schedules the contacts with the initial peers of a download: those the caller named and then those that answered the
        /// interrupted download.
        /// </summary>
        /// <param name="request">What to download.</param>
        /// <returns>The schedule, in which every endpoint is due.</returns>
        private InitialPeers CreateInitialPeers(DownloadRequest request)
        {
            var peers = new List<InitialPeer>();
            foreach (var endpoint in request.InitialPeers)
            {
                AddInitialPeer(peers, endpoint, _context.Options.PreferredTransport);
            }
            foreach (var endpoint in request.Resumed?.Endpoints ?? Array.Empty<DHTEndpoint>())
            {
                AddInitialPeer(peers, endpoint.ToIPEndPoint(DHTTransport.Tcp), DHTTransport.Tcp);
                AddInitialPeer(peers, endpoint.ToIPEndPoint(DHTTransport.Udp), DHTTransport.Udp);
            }
            return new InitialPeers(peers, _context.Options.ContactParallelism);
        }

        /// <summary>Adds an endpoint to the initial peers of a download unless it is there already.</summary>
        /// <param name="peers">The initial peers.</param>
        /// <param name="endpoint">The endpoint, or null for none.</param>
        /// <param name="first">The transport to try first.</param>
        private static void AddInitialPeer(List<InitialPeer> peers, IPEndPoint? endpoint, DHTTransport first)
        {
            if (endpoint != null && !peers.Exists(peer => peer.Endpoint.Equals(endpoint)))
            {
                peers.Add(new InitialPeer(endpoint, first));
            }
        }

        /// <summary>
        /// Fills the destination with every block it lacks, and announces this node to the swarm meanwhile, so that others can ask
        /// it for blocks.
        /// </summary>
        /// <param name="progress">What the download has achieved so far, which gains the blocks.</param>
        /// <param name="request">What to download.</param>
        /// <param name="search">The search that returned the manifest, or null if it was known before.</param>
        /// <param name="cancellation">The lifetime of the operation, cancelled if the download fails.</param>
        /// <returns>Completion after the last block was written and this node was announced.</returns>
        /// <exception cref="IOException">No peer supplied a missing block in time, or the store or destination failed.</exception>
        /// <exception cref="OperationCanceledException">The download was cancelled.</exception>
        private async Task FillAsync(DownloadProgress progress, DownloadRequest request, ManifestSearch? search, CancellationTokenSource cancellation)
        {
            var content = progress.Content;
            var announcement = _announcer.AnnounceAsync(content.Manifest.InfoHash, publication: true, cancellation.Token);
            try
            {
                if (request.Resumed != null)
                {
                    await RestoreAsync(content, progress.Destination, request.Resumed, cancellation.Token).ConfigureAwait(false);
                }
                var initialPeers = search?.InitialPeers ?? CreateInitialPeers(request);
                using var download = new SwarmDownload(_swarm, progress, initialPeers, cancellation.Token);
                var held = content.CopyHeld();
                if (held.HeldCount > 0)
                {
                    download.AddLocal(new DHTPeer(_contact.LocalContact, Array.Empty<DHTEndpoint>()), held);
                }
                if (search != null)
                {
                    download.AddPeers(search);
                }
                await download.RunAsync().ConfigureAwait(false);
            }
            catch
            {
                cancellation.Cancel();
                TaskObserver.ObserveFault(announcement);
                throw;
            }
            await announcement.ConfigureAwait(false);
        }

        /// <summary>
        /// Reads back the blocks an earlier download wrote. Intact ones are stored and served at once; the others are left to be
        /// downloaded again.
        /// </summary>
        /// <param name="content">The local content that gains the blocks.</param>
        /// <param name="destination">The destination.</param>
        /// <param name="resumed">The state of the earlier download.</param>
        /// <param name="cancellationToken">Cancels reading and storing.</param>
        /// <returns>Completion after every such block was checked.</returns>
        /// <exception cref="IOException">The store or destination failed.</exception>
        /// <exception cref="OperationCanceledException">Reading or storing was cancelled.</exception>
        private async Task RestoreAsync(LocalContent content, BlockDestination destination, DownloadState resumed, CancellationToken cancellationToken)
        {
            var manifest = resumed.Manifest;
            var buffer = new byte[manifest.BlockSize];
            for (var index = 0; index < manifest.BlockCount; index++)
            {
                if (!resumed.Written.Has(index))
                {
                    continue;
                }
                var block = buffer.AsMemory(0, manifest.BlockLength(index));
                var isIntact = await destination.TryRestoreAsync(index, resumed.Tree, block, cancellationToken).ConfigureAwait(false);
                if (isIntact && content.FindHeld(index) == null)
                {
                    await _swarm.Blocks.KeepBlockAsync(content, index, block, resumed.Tree.Proof(index), cancellationToken).ConfigureAwait(false);
                }
            }
            var lost = resumed.Written.HeldCount - destination.WrittenCount;
            if (lost > 0)
            {
                _context.Log(LogLevel.Warning, "The destination changed since the download was interrupted; the affected blocks are downloaded again.");
            }
            _context.Log(LogLevel.Information, "An interrupted download was resumed.");
        }
    }
}
