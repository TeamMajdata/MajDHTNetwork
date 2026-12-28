using System;
using System.Net;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Stores a bounded observed endpoint without an additional object allocation.</summary>
    internal readonly struct ObservedRoute
    {
        /// <summary>Gets the privately owned observed endpoint.</summary>
        internal IPEndPoint Endpoint { get; }
        /// <summary>Gets the endpoint lease expiry.</summary>
        internal DateTimeOffset ExpiresAt { get; }

        /// <summary>Associates an endpoint with its retention deadline.</summary>
        /// <param name="endpoint">The privately owned endpoint.</param>
        /// <param name="expiresAt">The retention deadline.</param>
        internal ObservedRoute(IPEndPoint endpoint, DateTimeOffset expiresAt)
        {
            Endpoint = endpoint;
            ExpiresAt = expiresAt;
        }
    }
}
