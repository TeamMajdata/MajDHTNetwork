using System.IO;
using System.Net;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Describes where an incoming request came from: its socket source and, for a forwarded request, the Forwarder.</summary>
    internal readonly struct RequestOrigin
    {
        /// <summary>Gets the receiving transport.</summary>
        internal DHTTransport Transport { get; }
        /// <summary>Gets the observed socket source: the sender itself, or the Forwarder that delivered the request.</summary>
        internal IPEndPoint Endpoint { get; }
        /// <summary>Gets the authenticated Forwarder that delivered the request, or null when the sender sent it directly.</summary>
        internal DHTContact? Forwarder { get; }
        /// <summary>Gets whether the socket source is the sender, so the source endpoint is an observation of the sender.</summary>
        internal bool IsDirect => Forwarder == null;

        /// <summary>Creates a request origin.</summary>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="endpoint">The observed socket source.</param>
        /// <param name="forwarder">The delivering Forwarder, or null.</param>
        internal RequestOrigin(DHTTransport transport, IPEndPoint endpoint, DHTContact? forwarder)
        {
            Transport = transport;
            Endpoint = endpoint;
            Forwarder = forwarder;
        }

        /// <summary>Rejects a control operation whose observed source would be a Forwarder instead of the sender.</summary>
        /// <exception cref="InvalidDataException">The request was delivered by a Forwarder.</exception>
        internal void RequireDirect()
        {
            if (!IsDirect)
            {
                throw new InvalidDataException("Endpoint-observing operations cannot be forwarded.");
            }
        }
    }
}
