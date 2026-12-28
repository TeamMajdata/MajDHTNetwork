using System;
using System.Net;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>A Traversal node's introduction of one registered peer to another, shared only by that pair and transport.</summary>
    public readonly struct TraversalIntroduction
    {
        /// <summary>Gets the introduced peer's signed contact.</summary>
        public DHTContact Peer { get; }
        /// <summary>Gets the endpoint the Traversal node observed for the introduced peer on the introduced transport.</summary>
        public IPEndPoint Endpoint { get; }
        /// <summary>Gets the random 16-byte ticket both peers send in their Punch probes.</summary>
        public ReadOnlyMemory<byte> Ticket { get; }
        /// <summary>Gets the ticket expiry.</summary>
        public DateTimeOffset ExpiresAt { get; }

        /// <summary>Creates an introduction.</summary>
        /// <param name="peer">The introduced peer's contact.</param>
        /// <param name="endpoint">The observed endpoint of the introduced peer.</param>
        /// <param name="ticket">The 16-byte ticket.</param>
        /// <param name="expiresAt">The ticket expiry.</param>
        /// <exception cref="ArgumentNullException">The peer or endpoint is null.</exception>
        /// <exception cref="ArgumentException">The ticket is not 16 bytes long.</exception>
        public TraversalIntroduction(DHTContact peer, IPEndPoint endpoint, ReadOnlyMemory<byte> ticket, DateTimeOffset expiresAt)
        {
            if (ticket.Length != TraversalMessage.TicketLength)
            {
                throw new ArgumentException("An introduction ticket must contain 16 bytes.", nameof(ticket));
            }
            Peer = peer ?? throw new ArgumentNullException(nameof(peer));
            Endpoint = endpoint ?? throw new ArgumentNullException(nameof(endpoint));
            Ticket = ticket;
            ExpiresAt = expiresAt;
        }
    }
}
