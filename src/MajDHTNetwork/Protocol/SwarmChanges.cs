using System;
using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>What a node tells another peer of a swarm about its other peers.</summary>
    public sealed class SwarmChanges
    {
        /// <summary>Gets a value that names nobody, which is always allowed.</summary>
        public static SwarmChanges None { get; } = new SwarmChanges(Array.Empty<DHTPeer>(), Array.Empty<string>());
        /// <summary>Gets the peers the node met recently, each at the endpoints it observed.</summary>
        public IReadOnlyList<DHTPeer> Present { get; }
        /// <summary>
        /// Gets the node identifiers of the peers the node may have named recently but no longer does, because they left, became
        /// unreachable or sent false data; the latest one first.
        /// </summary>
        public IReadOnlyList<string> Departed { get; }

        /// <summary>Combines the two lists.</summary>
        /// <param name="present">The peers met recently.</param>
        /// <param name="departed">The lowercase node identifiers of the peers no longer named, the latest one first.</param>
        /// <exception cref="ArgumentNullException">A list is null.</exception>
        public SwarmChanges(IReadOnlyList<DHTPeer> present, IReadOnlyList<string> departed)
        {
            Present = present ?? throw new ArgumentNullException(nameof(present));
            Departed = departed ?? throw new ArgumentNullException(nameof(departed));
        }
    }
}
