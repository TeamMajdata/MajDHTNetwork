using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>
    /// A running download started by <see cref="MajDHTNode.StartDownload"/>. Its state can be exported at any time, so that a
    /// later download continues where this one was interrupted. Disposing it stops the download.
    /// </summary>
    public sealed class DHTDownload : IAsyncDisposable
    {
        /// <summary>Stops the download. It is never disposed, because it holds no resources and may be cancelled repeatedly.</summary>
        private readonly CancellationTokenSource _stop = new CancellationTokenSource();
        /// <summary>What the download has achieved, or null until the manifest is known.</summary>
        private volatile DownloadProgress? _progress;

        /// <summary>Gets the manifest, or null until a peer supplied it.</summary>
        public DHTManifest? Manifest => _progress?.Destination.Manifest;
        /// <summary>Gets the number of blocks of the content, or zero until the manifest is known.</summary>
        public int BlockCount => Manifest?.BlockCount ?? 0;
        /// <summary>Gets the number of verified blocks that were written to the destination.</summary>
        public int CompletedBlocks => _progress?.Destination.WrittenCount ?? 0;
        /// <summary>
        /// Gets the outcome: the manifest after all blocks were verified and written, or the failures described at
        /// <see cref="MajDHTNode.DownloadAsync"/>. Nothing uses the destination any more once it completes.
        /// </summary>
        public Task<DHTManifest> Completion { get; }

        /// <summary>Starts a download in the background.</summary>
        /// <param name="work">Performs the download until the given token is cancelled, and reports to the given instance.</param>
        internal DHTDownload(Func<DHTDownload, CancellationToken, Task<DHTManifest>> work)
        {
            Completion = Task.Run(() => work(this, _stop.Token));
        }

        /// <summary>
        /// Flushes the destination and exports which blocks it has, together with the endpoints of up to sixteen peers that
        /// answered last. Persist the result next to the destination and pass both to <see cref="MajDHTNode.StartDownload"/> to
        /// continue. The state is available while the download runs and after it ended for any reason, as long as the destination
        /// is open.
        /// </summary>
        /// <remarks>
        /// The infohash authenticates the state except for the endpoints: whoever can alter it can make a node contact other
        /// addresses, but not accept other content. It reveals the IP addresses of other nodes.
        /// </remarks>
        /// <param name="cancellationToken">Cancels waiting for the destination.</param>
        /// <returns>An owned state without content. It takes about 32 to 64 bytes per block and at most 2 KiB for the endpoints.</returns>
        /// <exception cref="InvalidOperationException">The manifest is not known yet, so there is nothing to resume.</exception>
        /// <exception cref="IOException">The destination failed.</exception>
        /// <exception cref="ObjectDisposedException">The destination was closed.</exception>
        /// <exception cref="OperationCanceledException">Waiting was cancelled.</exception>
        public async Task<byte[]> ExportStateAsync(CancellationToken cancellationToken = default)
        {
            var progress = _progress ?? throw new InvalidOperationException("The download has not received the manifest yet.");
            return await progress.ExportStateAsync(cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Stops the download if it still runs and waits until nothing uses the destination any more; never throws its failure.</summary>
        /// <returns>Completion after the download ended.</returns>
        public async ValueTask DisposeAsync()
        {
            _stop.Cancel();
            await Task.WhenAny(Completion).ConfigureAwait(false);
            // Reading the exception marks it as observed for a caller that is not interested in the outcome.
            _ = Completion.Exception;
        }

        /// <summary>Makes the progress visible once the manifest is known.</summary>
        /// <param name="progress">What the download has achieved so far, which it keeps up to date.</param>
        internal void Begin(DownloadProgress progress)
        {
            _progress = progress;
        }
    }
}
