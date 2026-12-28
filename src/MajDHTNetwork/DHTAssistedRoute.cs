using System;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>
    /// One assisted attempt through a Traversal or Forwarder node: hole punching coordinated by a Traversal node, forwarding
    /// through a Forwarder, or both in that order when the assistant has both capabilities.
    /// </summary>
    public sealed class DHTAssistedRoute
    {
        /// <summary>Gets the assisting node at the endpoints it was observed.</summary>
        public DHTPeer Assistant { get; }
        /// <summary>
        /// Gets whether to ask the assistant, when it is a Traversal node, for a direct introduction before forwarding;
        /// punching registers with the assistant when this node is not registered yet and is skipped when NAT traversal is
        /// disabled.
        /// </summary>
        public bool AttemptPunch { get; }

        /// <summary>Creates an assisted attempt.</summary>
        /// <param name="assistant">The assisting node.</param>
        /// <param name="attemptPunch">Whether to try hole punching first.</param>
        /// <exception cref="ArgumentNullException">The assistant is null.</exception>
        public DHTAssistedRoute(DHTPeer assistant, bool attemptPunch)
        {
            Assistant = assistant ?? throw new ArgumentNullException(nameof(assistant));
            AttemptPunch = attemptPunch;
        }
    }
}
