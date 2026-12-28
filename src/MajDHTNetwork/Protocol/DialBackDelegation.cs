using System;
using System.Collections.Generic;
using System.Net;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The arguments of a <see cref="TraversalAction.DialBackAssist"/> request from a Traversal node to a helper.</summary>
    public readonly struct DialBackDelegation
    {
        /// <summary>Gets the signed contact of the node whose reachability is checked.</summary>
        public DHTContact Owner { get; }
        /// <summary>Gets the transport to probe.</summary>
        public DHTTransport Transport { get; }
        /// <summary>Gets the address the Traversal node observed for the owner, which is the only address to probe.</summary>
        public IPAddress TargetAddress { get; }
        /// <summary>Gets the one to three candidate ports, in index order.</summary>
        public IReadOnlyList<int> Ports { get; }
        /// <summary>Gets the 16-byte nonce the probes carry.</summary>
        public ReadOnlyMemory<byte> Nonce { get; }
        /// <summary>Gets the dial-back expiry.</summary>
        public DateTimeOffset ExpiresAt { get; }

        /// <summary>Creates a dial-back delegation.</summary>
        /// <param name="owner">The contact of the node to probe.</param>
        /// <param name="transport">The transport to probe.</param>
        /// <param name="targetAddress">The observed address.</param>
        /// <param name="ports">The candidate ports.</param>
        /// <param name="nonce">The 16-byte nonce.</param>
        /// <param name="expiresAt">The dial-back expiry.</param>
        /// <exception cref="ArgumentNullException">The owner, address or port list is null.</exception>
        /// <exception cref="ArgumentException">The transport, nonce length or port list is invalid.</exception>
        public DialBackDelegation(DHTContact owner, DHTTransport transport, IPAddress targetAddress, IReadOnlyList<int> ports, ReadOnlyMemory<byte> nonce,
            DateTimeOffset expiresAt)
        {
            if (transport != DHTTransport.Tcp && transport != DHTTransport.Udp)
            {
                throw new ArgumentException("A TCP or UDP transport is required.", nameof(transport));
            }
            if (nonce.Length != TraversalMessage.NonceLength)
            {
                throw new ArgumentException("A dial-back nonce must contain 16 bytes.", nameof(nonce));
            }
            TraversalMessage.CheckPorts(ports);
            Owner = owner ?? throw new ArgumentNullException(nameof(owner));
            Transport = transport;
            TargetAddress = targetAddress ?? throw new ArgumentNullException(nameof(targetAddress));
            Ports = ports;
            Nonce = nonce;
            ExpiresAt = expiresAt;
        }
    }
}
