using System.Diagnostics;
using System.Net;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>One authenticated announcement: a peer that claims to serve content, and where and until when it claimed so.</summary>
    internal sealed class SwarmClaim
    {
        /// <summary>Gets the peer at the endpoints observed for it.</summary>
        internal DHTPeer Peer { get; }
        /// <summary>Gets the observed source address of the last announcement.</summary>
        internal IPAddress Address { get; }
        /// <summary>The <see cref="Stopwatch"/> timestamp at which the claim lapses.</summary>
        private readonly long _deadline;
        /// <summary>Gets whether the claim or the lease of its contact ended.</summary>
        internal bool IsExpired => Stopwatch.GetTimestamp() >= _deadline || Peer.IsExpired;

        /// <summary>Creates a claim.</summary>
        /// <param name="peer">The announcing peer.</param>
        /// <param name="address">The announcement's source address.</param>
        /// <param name="deadline">The <see cref="Stopwatch"/> timestamp at which the claim lapses.</param>
        internal SwarmClaim(DHTPeer peer, IPAddress address, long deadline)
        {
            Peer = peer;
            Address = address;
            _deadline = deadline;
        }
    }
}
