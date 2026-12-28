#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Selects how much effort a request spends on reaching its recipient.</summary>
    internal enum RequestRouting
    {
        /// <summary>Tries the direct routes one after another and then punches a path through Traversal nodes.</summary>
        DirectOrPunched,
        /// <summary>
        /// Uses direct routes only, starts the next one while a silent one is still pending, and gives up after one request
        /// timeout in total. Lookups and announcements use it because they can always turn to another node.
        /// </summary>
        DirectOnly
    }
}
