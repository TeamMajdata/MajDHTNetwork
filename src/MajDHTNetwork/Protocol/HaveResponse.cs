using System;
using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The decoded result of a Have request.</summary>
    public readonly struct HaveResponse
    {
        /// <summary>Gets the manifest, whose infohash equals the requested one.</summary>
        public DHTManifest Manifest { get; }
        /// <summary>Gets the blocks the responder claims to serve.</summary>
        public Bitfield Blocks { get; }
        /// <summary>
        /// Gets the peers the responder claims to know from the swarm, each at the endpoints the responder observed; empty for
        /// <see cref="HaveMode.Blocks"/>.
        /// </summary>
        public IReadOnlyList<DHTPeer> Peers { get; }

        /// <summary>Creates a Have result.</summary>
        /// <param name="manifest">The manifest.</param>
        /// <param name="blocks">The claimed blocks.</param>
        /// <param name="peers">The named peers.</param>
        /// <exception cref="ArgumentNullException">A value is null.</exception>
        public HaveResponse(DHTManifest manifest, Bitfield blocks, IReadOnlyList<DHTPeer> peers)
        {
            Manifest = manifest ?? throw new ArgumentNullException(nameof(manifest));
            Blocks = blocks ?? throw new ArgumentNullException(nameof(blocks));
            Peers = peers ?? throw new ArgumentNullException(nameof(peers));
        }
    }
}
