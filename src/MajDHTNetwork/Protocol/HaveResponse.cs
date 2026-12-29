using System;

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
        /// Gets what the responder claims to know about other peers of the swarm; nothing for <see cref="HaveMode.Blocks"/>.
        /// </summary>
        public SwarmChanges Changes { get; }

        /// <summary>Creates a Have result.</summary>
        /// <param name="manifest">The manifest.</param>
        /// <param name="blocks">The claimed blocks.</param>
        /// <param name="changes">The claims about other peers.</param>
        /// <exception cref="ArgumentNullException">A value is null.</exception>
        public HaveResponse(DHTManifest manifest, Bitfield blocks, SwarmChanges changes)
        {
            Manifest = manifest ?? throw new ArgumentNullException(nameof(manifest));
            Blocks = blocks ?? throw new ArgumentNullException(nameof(blocks));
            Changes = changes ?? throw new ArgumentNullException(nameof(changes));
        }
    }
}
