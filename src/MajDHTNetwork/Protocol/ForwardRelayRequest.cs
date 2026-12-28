using System;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The decoded arguments of a Forward <see cref="ForwardAction.Relay"/> request.</summary>
    public readonly struct ForwardRelayRequest
    {
        /// <summary>Gets the final recipient's node identifier.</summary>
        public string DestinationId { get; }
        /// <summary>Gets the opaque inner envelope, sealed to the destination, borrowing the request body.</summary>
        public ReadOnlyMemory<byte> Envelope { get; }

        /// <summary>Creates the arguments of a Relay action.</summary>
        /// <param name="destinationId">The final recipient's node identifier.</param>
        /// <param name="envelope">The opaque inner envelope.</param>
        /// <exception cref="ArgumentNullException">The destination is null.</exception>
        public ForwardRelayRequest(string destinationId, ReadOnlyMemory<byte> envelope)
        {
            DestinationId = destinationId ?? throw new ArgumentNullException(nameof(destinationId));
            Envelope = envelope;
        }
    }
}
