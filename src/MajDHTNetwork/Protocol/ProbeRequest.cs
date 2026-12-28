using System;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The decoded arguments of a Probe request.</summary>
    public readonly struct ProbeRequest
    {
        /// <summary>Gets the 16-byte dial-back nonce issued by the Traversal node, borrowing the request body.</summary>
        public ReadOnlyMemory<byte> Nonce { get; }
        /// <summary>Gets the index of the probed port in the dial-back's candidate port list.</summary>
        public int PortIndex { get; }

        /// <summary>Creates the arguments of a Probe request.</summary>
        /// <param name="nonce">The dial-back nonce.</param>
        /// <param name="portIndex">The candidate port index.</param>
        /// <exception cref="ArgumentException">The nonce is not 16 bytes long.</exception>
        /// <exception cref="ArgumentOutOfRangeException">The index is outside the candidate port range.</exception>
        public ProbeRequest(ReadOnlyMemory<byte> nonce, int portIndex)
        {
            if (nonce.Length != ProbeMessage.NonceLength)
            {
                throw new ArgumentException("A dial-back nonce must contain 16 bytes.", nameof(nonce));
            }
            if (portIndex < 0 || portIndex >= TraversalMessage.MaxProbePorts)
            {
                throw new ArgumentOutOfRangeException(nameof(portIndex));
            }
            Nonce = nonce;
            PortIndex = portIndex;
        }
    }
}
