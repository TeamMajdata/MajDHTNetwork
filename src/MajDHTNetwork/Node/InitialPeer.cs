using System;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>An endpoint at which a download was told to look for a peer, and what became of it.</summary>
    internal sealed class InitialPeer
    {
        /// <summary>Gets the endpoint, which applies to both transports.</summary>
        internal IPEndPoint Endpoint { get; }
        /// <summary>Gets the transport to try first.</summary>
        internal DHTTransport First { get; }
        /// <summary>Gets or sets the node identifier of whoever answered there last, or null while nobody did.</summary>
        internal string? NodeId { get; set; }
        /// <summary>Gets or sets whether the endpoint is being contacted.</summary>
        internal bool IsBeingContacted { get; set; }
        /// <summary>Gets or sets when the last contact ended, or null before the first one.</summary>
        internal TimeSpan? LastContact { get; set; }

        /// <summary>Creates an endpoint that was not contacted yet.</summary>
        /// <param name="endpoint">The endpoint.</param>
        /// <param name="first">The transport to try first.</param>
        internal InitialPeer(IPEndPoint endpoint, DHTTransport first)
        {
            Endpoint = endpoint;
            First = first;
        }
    }
}
