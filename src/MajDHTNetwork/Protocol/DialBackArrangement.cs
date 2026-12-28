using System;
using System.Collections.Generic;
using System.Net;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The result of a <see cref="TraversalAction.DialBack"/> request once a helper accepted the dial-back.</summary>
    public readonly struct DialBackArrangement
    {
        /// <summary>Gets the endpoint the Traversal node observed for the requester; its address is the only address the helper probes.</summary>
        public IPEndPoint Observed { get; }
        /// <summary>Gets the node identifier of the helper that will send the probes.</summary>
        public string HelperId { get; }
        /// <summary>Gets the 16-byte nonce the probes carry.</summary>
        public ReadOnlyMemory<byte> Nonce { get; }
        /// <summary>Gets the dial-back expiry.</summary>
        public DateTimeOffset ExpiresAt { get; }
        /// <summary>Gets the one to three candidate ports the helper probes, in index order.</summary>
        public IReadOnlyList<int> Ports { get; }

        /// <summary>Creates a dial-back arrangement.</summary>
        /// <param name="observed">The observed requester endpoint.</param>
        /// <param name="helperId">The helper's node identifier.</param>
        /// <param name="nonce">The 16-byte nonce.</param>
        /// <param name="expiresAt">The dial-back expiry.</param>
        /// <param name="ports">The candidate ports.</param>
        /// <exception cref="ArgumentNullException">The endpoint, helper or port list is null.</exception>
        /// <exception cref="ArgumentException">The nonce length or the port list is invalid.</exception>
        public DialBackArrangement(IPEndPoint observed, string helperId, ReadOnlyMemory<byte> nonce, DateTimeOffset expiresAt, IReadOnlyList<int> ports)
        {
            if (nonce.Length != TraversalMessage.NonceLength)
            {
                throw new ArgumentException("A dial-back nonce must contain 16 bytes.", nameof(nonce));
            }
            TraversalMessage.CheckPorts(ports);
            Observed = observed ?? throw new ArgumentNullException(nameof(observed));
            HelperId = helperId ?? throw new ArgumentNullException(nameof(helperId));
            Nonce = nonce;
            ExpiresAt = expiresAt;
            Ports = ports;
        }
    }
}
