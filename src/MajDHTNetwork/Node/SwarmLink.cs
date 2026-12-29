#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>The parts a download needs to find the peers of its swarm and to request blocks from them.</summary>
    internal sealed class SwarmLink
    {
        /// <summary>Gets the bootstrap and iterative lookups.</summary>
        internal PeerDiscovery Discovery { get; }
        /// <summary>Gets the questions for manifests and held blocks.</summary>
        internal SwarmClient Swarm { get; }
        /// <summary>Gets the authenticated block transfers and storage.</summary>
        internal BlockDownloader Blocks { get; }
        /// <summary>Gets the requests that may outlive the download that sent them.</summary>
        internal DetachedWork Detached { get; }
        /// <summary>Gets the messages that this node left a swarm.</summary>
        internal SwarmDeparture Departure { get; }

        /// <summary>Combines the parts.</summary>
        /// <param name="discovery">The bootstrap and iterative lookups.</param>
        /// <param name="swarm">The questions for manifests and held blocks.</param>
        /// <param name="blocks">The authenticated block transfers and storage.</param>
        /// <param name="detached">The requests that may outlive the download that sent them.</param>
        /// <param name="departure">The messages that this node left a swarm.</param>
        internal SwarmLink(PeerDiscovery discovery, SwarmClient swarm, BlockDownloader blocks, DetachedWork detached, SwarmDeparture departure)
        {
            Discovery = discovery;
            Swarm = swarm;
            Blocks = blocks;
            Detached = detached;
            Departure = departure;
        }
    }
}
