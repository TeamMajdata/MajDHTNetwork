using System;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>Advertises the operations a node permits.</summary>
    [Flags]
    public enum DHTCapabilities
    {
        /// <summary>Participates in discovery and downloads content.</summary>
        Download = 1,
        /// <summary>Serves locally available content blocks.</summary>
        Provide = 2,
        /// <summary>
        /// Coordinates direct connections: observes the endpoints of registered peers, introduces two peers to each other for
        /// TCP or UDP hole punching and arranges or performs the dial-backs that probe direct reachability.
        /// </summary>
        Traversal = 4
    }
}
