#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The first byte of every Forward request.</summary>
    public enum ForwardAction : byte
    {
        /// <summary>Opens or refreshes the sender's forwarding session: the forwarder records the observed source endpoint.</summary>
        Session = 0,
        /// <summary>Asks the forwarder to relay an opaque envelope to a destination and return the destination's opaque response.</summary>
        Relay = 1,
        /// <summary>Delivers a relayed opaque envelope from the forwarder to its destination, which returns its opaque response.</summary>
        Deliver = 2
    }
}
