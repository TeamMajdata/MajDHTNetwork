#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>Identifies a signed encrypted request operation.</summary>
    public enum Operation : byte
    {
        /// <summary>Returns the current authenticated contact.</summary>
        Ping = 1,
        /// <summary>Looks up nodes, records or providers.</summary>
        Find = 2,
        /// <summary>Stores a signed record and authenticated provider claim.</summary>
        Store = 3,
        /// <summary>Returns an authenticated content block.</summary>
        Block = 4,
        /// <summary>Opens a forwarding session, relays one opaque request through a Forwarder or delivers one to its destination.</summary>
        Forward = 5,
        /// <summary>Registers observed endpoints, coordinates an authenticated introduction or arranges a dial-back.</summary>
        Traversal = 6,
        /// <summary>Confirms an introduced direct path.</summary>
        Punch = 7,
        /// <summary>Learns an unknown endpoint's signed contact; the request is signed but not encrypted.</summary>
        Hello = 8,
        /// <summary>Delivers an independent dial-back that proves an observed endpoint is reachable.</summary>
        Probe = 9
    }
}
