using System.Net;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds the external endpoint verified for one address family.</summary>
    internal sealed class VerifiedEndpoint
    {
        /// <summary>Gets the verified external address.</summary>
        internal IPAddress Address { get; }
        /// <summary>Gets or sets the verified TCP port, or zero.</summary>
        internal int TcpPort { get; set; }
        /// <summary>Gets or sets the verified UDP port, or zero.</summary>
        internal int UdpPort { get; set; }

        /// <summary>Creates an entry with no verified ports.</summary>
        /// <param name="address">The verified external address.</param>
        internal VerifiedEndpoint(IPAddress address)
        {
            Address = address;
        }
    }
}
