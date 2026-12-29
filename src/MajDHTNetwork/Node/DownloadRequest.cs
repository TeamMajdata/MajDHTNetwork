using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>What a caller asked to download, after all arguments were checked.</summary>
    internal sealed class DownloadRequest
    {
        /// <summary>The maximum number of endpoints a caller can name.</summary>
        internal const int MaxInitialPeers = 16;

        /// <summary>Gets the lowercase infohash.</summary>
        internal string InfoHash { get; }
        /// <summary>Gets the caller-owned destination.</summary>
        internal Stream Destination { get; }
        /// <summary>Gets the state of the earlier download that wrote to the destination, or null.</summary>
        internal DownloadState? Resumed { get; }
        /// <summary>Gets the endpoints of nodes that may serve the content.</summary>
        internal IReadOnlyList<IPEndPoint> InitialPeers { get; }

        /// <summary>Checks and copies the arguments.</summary>
        /// <param name="infoHash">The lowercase infohash.</param>
        /// <param name="destination">The destination.</param>
        /// <param name="resumeState">The state of an earlier download, or null.</param>
        /// <param name="initialPeers">The endpoints of nodes that may serve the content, or null.</param>
        /// <exception cref="ArgumentException">
        /// The infohash or an endpoint is invalid, there are too many endpoints, or the destination lacks an ability.
        /// </exception>
        /// <exception cref="InvalidDataException">The state is damaged or belongs to other content.</exception>
        internal DownloadRequest(string infoHash, Stream destination, byte[]? resumeState = null, IReadOnlyList<IPEndPoint>? initialPeers = null)
        {
            Crypto.ParseHash(infoHash);
            BlockDestination.Check(destination, resumeState != null);
            InfoHash = infoHash;
            Destination = destination;
            InitialPeers = NetworkScope.CopyRemoteEndpoints(initialPeers, MaxInitialPeers, nameof(initialPeers));
            Resumed = resumeState == null ? null : DownloadState.Parse(resumeState, infoHash);
        }
    }
}
