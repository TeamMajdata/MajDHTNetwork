#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>Selects what a Find request looks up.</summary>
    public enum FindMode : byte
    {
        /// <summary>Finds nodes near a 64-digit routing identifier.</summary>
        Nodes = 0,
        /// <summary>Resolves a canonical key to its signed record and the record's providers.</summary>
        Record = 1,
        /// <summary>Finds providers of a complete-file hash.</summary>
        Providers = 2
    }
}
