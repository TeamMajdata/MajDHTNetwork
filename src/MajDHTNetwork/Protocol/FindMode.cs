#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>Selects what a Find request looks up.</summary>
    public enum FindMode : byte
    {
        /// <summary>Finds only the nodes nearest to a routing identifier.</summary>
        Nodes = 0,
        /// <summary>Also finds peers that serve the content whose infohash is the target.</summary>
        Peers = 1
    }
}
