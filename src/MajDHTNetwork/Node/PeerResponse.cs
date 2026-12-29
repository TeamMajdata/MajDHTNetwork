using System;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>The authenticated response body of a peer and where the peer answered.</summary>
    internal readonly struct PeerResponse : IDisposable
    {
        /// <summary>The authenticated contact of the peer.</summary>
        private readonly DHTContact _contact;

        /// <summary>Gets the response body in its received frame, which disposing this value releases.</summary>
        internal OwnedMemory Body { get; }
        /// <summary>Gets the observed endpoint that answered, or null for punched routes and hosted bindings.</summary>
        internal DHTEndpoint? Observed { get; }
        /// <summary>Gets the address that answered, which may be a mapping towards this node only.</summary>
        internal IPAddress Address { get; }

        /// <summary>Combines a response body with its origin.</summary>
        /// <param name="body">The response body in its received frame.</param>
        /// <param name="contact">The authenticated contact of the peer.</param>
        /// <param name="observed">The observed endpoint that answered, or null.</param>
        /// <param name="address">The address that answered.</param>
        internal PeerResponse(OwnedMemory body, DHTContact contact, DHTEndpoint? observed, IPAddress address)
        {
            Body = body;
            _contact = contact;
            Observed = observed;
            Address = address;
        }

        /// <summary>Describes the peer as others may know it.</summary>
        /// <returns>The peer at the endpoint this response proved, or without endpoints when only this node can use the path.</returns>
        internal DHTPeer ProvenPeer()
        {
            return new DHTPeer(_contact, Observed == null ? Array.Empty<DHTEndpoint>() : new[] { Observed });
        }

        /// <summary>Releases the received frame.</summary>
        public void Dispose()
        {
            Body.Dispose();
        }
    }
}
