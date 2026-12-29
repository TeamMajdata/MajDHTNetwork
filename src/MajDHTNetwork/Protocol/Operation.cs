#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>Identifies a signed encrypted request operation.</summary>
    public enum Operation : byte
    {
        /// <summary>Returns the current authenticated contact.</summary>
        Ping = 1,
        /// <summary>Looks up the nodes nearest to an identifier and the peers of a swarm.</summary>
        Find = 2,
        /// <summary>Lists the sender as a peer that serves an infohash.</summary>
        Announce = 3,
        /// <summary>Returns an authenticated content block.</summary>
        Block = 4,
        /// <summary>Returns the manifest of an infohash and the blocks the receiver serves.</summary>
        Have = 5,
        /// <summary>Registers observed endpoints or coordinates an authenticated introduction.</summary>
        Traversal = 6,
        /// <summary>Confirms an introduced direct path.</summary>
        Punch = 7,
        /// <summary>Learns an unknown endpoint's signed contact; the request is signed but not encrypted.</summary>
        Hello = 8,
        /// <summary>Tells that the sender no longer serves some infohashes.</summary>
        Leave = 9
    }
}
