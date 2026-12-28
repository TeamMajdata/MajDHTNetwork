using System.Collections.Generic;
using System.Net;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds the mutable counters of one peer and its routes under the statistics lock.</summary>
    internal sealed class PeerCounters
    {
        /// <summary>Gets the counters over all routes.</summary>
        internal LinkCounters Total { get; } = new LinkCounters();
        /// <summary>Gets the counters of each transport and endpoint.</summary>
        internal Dictionary<(DHTTransport Transport, IPEndPoint Endpoint), LinkCounters> Routes { get; } =
            new Dictionary<(DHTTransport, IPEndPoint), LinkCounters>();

        /// <summary>Creates an immutable snapshot.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <returns>The snapshot.</returns>
        internal DHTPeerStatistics Snapshot(string nodeId)
        {
            var routes = new List<DHTRouteStatistics>(Routes.Count);
            foreach (var entry in Routes)
            {
                routes.Add(new DHTRouteStatistics(entry.Key.Endpoint, entry.Key.Transport, entry.Value.Sent, entry.Value.Lost,
                    entry.Value.LastUpdated));
            }
            return new DHTPeerStatistics(nodeId, Total.Sent, Total.Lost, Total.LastUpdated, routes);
        }
    }
}
