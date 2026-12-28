using System;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Owns this node's ongoing session with one Traversal node or Forwarder.</summary>
    internal sealed class AssistantSession
    {
        /// <summary>Gets or sets the assistant with its latest authenticated contact.</summary>
        internal DHTPeer Peer { get; set; }
        /// <summary>Gets or sets the observed background polling task.</summary>
        internal Task Work { get; set; } = Task.CompletedTask;
        /// <summary>Gets or sets the time of the most recent successful refresh.</summary>
        internal DateTimeOffset LastSuccess { get; set; }
        /// <summary>Gets or sets whether the session was live when last evaluated for hints.</summary>
        internal bool Live { get; set; } = true;

        /// <summary>Creates the lifetime-owned session state.</summary>
        /// <param name="peer">The authenticated assistant.</param>
        internal AssistantSession(DHTPeer peer)
        {
            Peer = peer;
            LastSuccess = DateTimeOffset.UtcNow;
        }
    }
}
