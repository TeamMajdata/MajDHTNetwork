using System.Net;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Associates an authenticated provider claim with the source address of its announcement.</summary>
    internal sealed class ProviderClaim
    {
        /// <summary>Gets the provider at the endpoints observed for it.</summary>
        internal DHTPeer Peer { get; }
        /// <summary>Gets the announcement's observed source address, or null for local claims.</summary>
        internal IPAddress? Address { get; }

        /// <summary>Creates a claim.</summary>
        /// <param name="peer">The provider contact.</param>
        /// <param name="address">The announcement's source address.</param>
        internal ProviderClaim(DHTPeer peer, IPAddress? address)
        {
            Peer = peer;
            Address = address;
        }
    }
}
