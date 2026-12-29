using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>What a download has achieved once the manifest is known, which is all that a later download needs to continue.</summary>
    internal sealed class DownloadProgress
    {
        /// <summary>Gets the local content that gains every verified block.</summary>
        internal LocalContent Content { get; }
        /// <summary>Gets the destination of the blocks.</summary>
        internal BlockDestination Destination { get; }
        /// <summary>Gets the peers that answered the download.</summary>
        internal AnsweredPeers Answered { get; }

        /// <summary>Combines the parts.</summary>
        /// <param name="content">The local content that gains every verified block.</param>
        /// <param name="destination">The destination of the blocks.</param>
        /// <param name="answered">The peers that answered the download.</param>
        internal DownloadProgress(LocalContent content, BlockDestination destination, AnsweredPeers answered)
        {
            Content = content;
            Destination = destination;
            Answered = answered;
        }

        /// <summary>Flushes the destination and exports the state of the download.</summary>
        /// <param name="cancellationToken">Cancels waiting for the destination.</param>
        /// <returns>The encoded <see cref="DownloadState"/>.</returns>
        /// <exception cref="IOException">The destination failed.</exception>
        /// <exception cref="ObjectDisposedException">The destination was closed.</exception>
        /// <exception cref="OperationCanceledException">Waiting was cancelled.</exception>
        internal async Task<byte[]> ExportStateAsync(CancellationToken cancellationToken)
        {
            var written = await Destination.FlushAsync(cancellationToken).ConfigureAwait(false);
            return Content.ExportState(written, Answered.Endpoints());
        }
    }
}
