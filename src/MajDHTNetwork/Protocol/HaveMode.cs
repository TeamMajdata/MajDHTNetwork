#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>Selects what a Have request asks for.</summary>
    public enum HaveMode : byte
    {
        /// <summary>Asks only for the manifest and the blocks the responder can serve.</summary>
        Blocks = 0,
        /// <summary>
        /// Also asks for other peers of the swarm. The requester takes part in the swarm itself, so the responder may name it to
        /// others.
        /// </summary>
        BlocksAndPeers = 1
    }
}
