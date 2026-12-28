using System;
using System.Net;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Stores an immutable introduction while retaining its owned contact and token memory.</summary>
    internal readonly struct PunchInvitation
    {
        /// <summary>Gets the verified final peer.</summary>
        internal DHTContact Peer { get; }
        /// <summary>Gets the transport to punch.</summary>
        internal DHTTransport Transport { get; }
        /// <summary>Gets the privately owned observed endpoint.</summary>
        internal IPEndPoint Endpoint { get; }
        /// <summary>Gets the shared random 128-bit ticket.</summary>
        internal ReadOnlyMemory<byte> Token { get; }
        /// <summary>Gets the ticket's absolute expiry.</summary>
        internal DateTimeOffset ExpiresAt { get; }

        /// <summary>Creates an introduction from authenticated Traversal data.</summary>
        /// <param name="peer">The verified final peer.</param>
        /// <param name="transport">The transport to punch.</param>
        /// <param name="endpoint">The observed endpoint.</param>
        /// <param name="token">The owned random ticket.</param>
        /// <param name="expiresAt">The absolute ticket expiry.</param>
        internal PunchInvitation(DHTContact peer, DHTTransport transport, IPEndPoint endpoint, ReadOnlyMemory<byte> token, DateTimeOffset expiresAt)
        {
            Peer = peer;
            Transport = transport;
            Endpoint = endpoint;
            Token = token;
            ExpiresAt = expiresAt;
        }
    }
}
