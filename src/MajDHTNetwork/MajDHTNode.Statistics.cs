using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork
{
    public sealed partial class MajDHTNode
    {
        /// <summary>Exchanges directly with a peer and records the exchange's transmissions in the peer's statistics.</summary>
        /// <param name="peer">The destination peer.</param>
        /// <param name="transport">The transport.</param>
        /// <param name="endpoint">The remote endpoint.</param>
        /// <param name="envelope">The sealed request.</param>
        /// <param name="cancellationToken">The request lifetime.</param>
        /// <returns>The opaque response in its received frame, still requiring authentication and released by the caller.</returns>
        /// <exception cref="IOException">No response arrived.</exception>
        /// <exception cref="OperationCanceledException">The request or node lifetime was cancelled.</exception>
        private async Task<OwnedMemory> ExchangeCountedAsync(DHTPeer peer, DHTTransport transport, IPEndPoint endpoint,
            ReadOnlyMemory<byte> envelope, CancellationToken cancellationToken)
        {
            var counter = new TransmissionCounter();
            try
            {
                return await _transport.ExchangeAtAsync(transport, endpoint, envelope, cancellationToken, counter).ConfigureAwait(false);
            }
            finally
            {
                _statistics.RecordTransmissions(peer.NodeId, transport, endpoint, counter);
            }
        }

        /// <summary>Gets a snapshot of the statistics of every peer contacted during this node's lifetime.</summary>
        public IReadOnlyList<DHTPeerStatistics> PeerStatistics => _statistics.PeerStatistics;

        /// <summary>Gets the statistics collected for one peer during this node's lifetime, including its per-route breakdown.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <returns>The snapshot, or null when no transmission to the peer was recorded.</returns>
        public DHTPeerStatistics? GetPeerStatistics(string nodeId)
        {
            return _statistics.GetPeerStatistics(nodeId);
        }
    }
}
