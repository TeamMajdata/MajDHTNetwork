using System.Net;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>One route on which a direct exchange may reach a peer.</summary>
    internal readonly struct DirectCandidate
    {
        /// <summary>Gets the transport.</summary>
        internal DHTTransport Transport { get; }
        /// <summary>Gets the remote endpoint.</summary>
        internal IPEndPoint Endpoint { get; }
        /// <summary>
        /// Gets whether the endpoint is a mapping towards this node, from a punched route or a hosted registration, rather than
        /// an endpoint observed for the peer that may be referred to others.
        /// </summary>
        internal bool IsMapping { get; }
        /// <summary>Gets the punched route the endpoint belongs to, if any.</summary>
        internal DirectRoute? Punched { get; }

        /// <summary>Creates a candidate.</summary>
        /// <param name="transport">The transport.</param>
        /// <param name="endpoint">The remote endpoint.</param>
        /// <param name="isMapping">Whether the endpoint is a mapping towards this node only.</param>
        /// <param name="punched">The punched route the endpoint belongs to, if any.</param>
        internal DirectCandidate(DHTTransport transport, IPEndPoint endpoint, bool isMapping, DirectRoute? punched)
        {
            Transport = transport;
            Endpoint = endpoint;
            IsMapping = isMapping;
            Punched = punched;
        }
    }
}
