using System;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>
    /// Lets an application make content available on demand when a peer asks for an infohash that this node does not serve,
    /// for example a pull-through replica that fetches the file from its origin.
    /// </summary>
    /// <remarks>
    /// Any node can ask for any infohash, so an implementation must cheaply decline every infohash it does not know before it
    /// does any work. Implementations must be thread-safe and should coalesce concurrent requests for the same content.
    /// </remarks>
    public interface IDHTContentFallback
    {
        /// <summary>
        /// Tries to make the requested content available locally, typically through
        /// <see cref="MajDHTNode.ImportContentAsync(DHTManifest, System.IO.Stream, CancellationToken)"/> or
        /// <see cref="MajDHTNode.DownloadAsync(string, System.IO.Stream, CancellationToken)"/>.
        /// The node answers the request afterwards when it serves the content; otherwise the peer receives an error and turns
        /// to other peers.
        /// </summary>
        /// <param name="infoHash">The lowercase infohash named by the request.</param>
        /// <param name="cancellationToken">The bounded lifetime of the incoming request; work may continue after it ends.</param>
        /// <returns>Whether the content was made available locally within the request lifetime.</returns>
        /// <exception cref="OperationCanceledException">The request lifetime ended.</exception>
        ValueTask<bool> TryAcquireAsync(string infoHash, CancellationToken cancellationToken);
    }
}
