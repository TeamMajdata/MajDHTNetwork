using System;
using System.Net;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Stores one endpoint observed for this node and its reporter.</summary>
    internal readonly struct EndpointObservation
    {
        /// <summary>Gets the observed endpoint of this node.</summary>
        internal IPEndPoint Endpoint { get; }
        /// <summary>Gets the address this node used to reach the reporter.</summary>
        internal IPAddress ReporterAddress { get; }
        /// <summary>Gets the observation time.</summary>
        internal DateTimeOffset ObservedAt { get; }

        /// <summary>Creates an observation.</summary>
        /// <param name="endpoint">The observed endpoint.</param>
        /// <param name="reporterAddress">The reporter's address.</param>
        /// <param name="observedAt">The observation time.</param>
        internal EndpointObservation(IPEndPoint endpoint, IPAddress reporterAddress, DateTimeOffset observedAt)
        {
            Endpoint = endpoint;
            ReporterAddress = reporterAddress;
            ObservedAt = observedAt;
        }
    }
}
