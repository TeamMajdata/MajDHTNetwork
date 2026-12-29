using System;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The decoded arguments of a Have request.</summary>
    public readonly struct HaveRequest
    {
        /// <summary>Gets what the request asks for.</summary>
        public HaveMode Mode { get; }
        /// <summary>Gets the lowercase infohash.</summary>
        public string InfoHash { get; }

        /// <summary>Creates the arguments of a Have request.</summary>
        /// <param name="mode">What the request asks for.</param>
        /// <param name="infoHash">The infohash.</param>
        /// <exception cref="ArgumentNullException">The infohash is null.</exception>
        public HaveRequest(HaveMode mode, string infoHash)
        {
            Mode = mode;
            InfoHash = infoHash ?? throw new ArgumentNullException(nameof(infoHash));
        }
    }
}
