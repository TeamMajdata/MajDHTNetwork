#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The first byte of every Traversal request.</summary>
    public enum TraversalAction : byte
    {
        /// <summary>Registers or refreshes the sender's observed endpoint and polls for a pending introduction.</summary>
        Register = 0,
        /// <summary>Asks the Traversal node to introduce the sender to another registered node for hole punching.</summary>
        Introduce = 1
    }
}
