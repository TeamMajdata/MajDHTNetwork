using System;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Tracks one pending dial-back requested by this node.</summary>
    internal sealed class DialBackJob
    {
        /// <summary>Gets the helper expected to send the probe.</summary>
        internal string HelperId { get; }
        /// <summary>Gets the transport being verified.</summary>
        internal DHTTransport Transport { get; }
        /// <summary>Gets the observed address being verified.</summary>
        internal IPAddress Address { get; }
        /// <summary>Gets the candidate ports.</summary>
        internal IReadOnlyList<int> Ports { get; }
        /// <summary>Gets the job expiry.</summary>
        internal DateTimeOffset ExpiresAt { get; }
        /// <summary>Gets the signal carrying the index of the first port that a probe reached.</summary>
        internal TaskCompletionSource<int> Success { get; } = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Creates a pending job.</summary>
        /// <param name="helperId">The expected helper.</param>
        /// <param name="transport">The transport.</param>
        /// <param name="address">The observed address.</param>
        /// <param name="ports">The candidate ports.</param>
        /// <param name="expiresAt">The expiry.</param>
        internal DialBackJob(string helperId, DHTTransport transport, IPAddress address, IReadOnlyList<int> ports, DateTimeOffset expiresAt)
        {
            HelperId = helperId;
            Transport = transport;
            Address = address;
            Ports = ports;
            ExpiresAt = expiresAt;
        }
    }
}
