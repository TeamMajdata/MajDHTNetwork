using System;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The decoded arguments of a Find request.</summary>
    public readonly struct FindRequest
    {
        /// <summary>Gets the lookup mode.</summary>
        public FindMode Mode { get; }
        /// <summary>Gets the lookup target: a routing identifier, a canonical key or a file hash, depending on the mode.</summary>
        public string Target { get; }

        /// <summary>Creates the arguments of a Find request.</summary>
        /// <param name="mode">The lookup mode.</param>
        /// <param name="target">The lookup target.</param>
        /// <exception cref="ArgumentNullException">The target is null.</exception>
        public FindRequest(FindMode mode, string target)
        {
            Mode = mode;
            Target = target ?? throw new ArgumentNullException(nameof(target));
        }
    }
}
