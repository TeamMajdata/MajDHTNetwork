using System;
using System.Collections.Generic;
using System.Net;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Counts the transmissions to every contacted peer and route behind its own lock, bounded by evicting the oldest entries.</summary>
    internal sealed class PeerStatisticsStore
    {
        /// <summary>The maximum number of peers whose statistics are retained; the least recently updated entry is evicted.</summary>
        private const int MaxPeerStatistics = 4096;
        /// <summary>The maximum number of routes retained per peer; the least recently updated route is evicted.</summary>
        private const int MaxRouteStatistics = 16;
        /// <summary>Protects the statistics ledger independently of the main state lock.</summary>
        private readonly object _statisticsGate = new object();
        /// <summary>The per-peer statistics collected during this node's lifetime.</summary>
        private readonly Dictionary<string, PeerCounters> _peerStatistics = new Dictionary<string, PeerCounters>(StringComparer.Ordinal);

        /// <inheritdoc cref="MajDHTNode.PeerStatistics" />
        internal IReadOnlyList<DHTPeerStatistics> PeerStatistics
        {
            get
            {
                lock (_statisticsGate)
                {
                    var result = new List<DHTPeerStatistics>(_peerStatistics.Count);
                    foreach (var entry in _peerStatistics)
                    {
                        result.Add(entry.Value.Snapshot(entry.Key));
                    }
                    return result.AsReadOnly();
                }
            }
        }

        /// <inheritdoc cref="MajDHTNode.GetPeerStatistics(string)" />
        internal DHTPeerStatistics? GetPeerStatistics(string nodeId)
        {
            lock (_statisticsGate)
            {
                return nodeId != null && _peerStatistics.TryGetValue(nodeId, out var counters) ? counters.Snapshot(nodeId) : null;
            }
        }

        /// <summary>Gets a peer's packet loss rate for provider ranking.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <returns>The loss rate, or zero for an unmeasured peer.</returns>
        internal double PacketLossRate(string nodeId)
        {
            lock (_statisticsGate)
            {
                return _peerStatistics.TryGetValue(nodeId, out var counters) ? counters.Total.LossRate : 0;
            }
        }

        /// <summary>Adds the transmissions of one completed exchange to a peer's and a route's statistics.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <param name="transport">The transport used.</param>
        /// <param name="endpoint">The remote endpoint used.</param>
        /// <param name="counter">The completed exchange's counter.</param>
        internal void RecordTransmissions(string nodeId, DHTTransport transport, IPEndPoint endpoint, TransmissionCounter counter)
        {
            if (counter.Sent == 0)
            {
                return;
            }
            var now = DateTimeOffset.UtcNow;
            lock (_statisticsGate)
            {
                if (!_peerStatistics.TryGetValue(nodeId, out var counters))
                {
                    if (_peerStatistics.Count >= MaxPeerStatistics)
                    {
                        EvictOldestLocked(_peerStatistics, entry => entry.Total.LastUpdated);
                    }
                    counters = new PeerCounters();
                    _peerStatistics.Add(nodeId, counters);
                }
                if (!counters.Routes.TryGetValue((transport, endpoint), out var route))
                {
                    if (counters.Routes.Count >= MaxRouteStatistics)
                    {
                        EvictOldestLocked(counters.Routes, entry => entry.LastUpdated);
                    }
                    route = new LinkCounters();
                    // Only a new route copies its endpoint, so the ledger key can never be mutated through a caller's endpoint.
                    counters.Routes.Add((transport, NetworkScope.CopyEndpoint(endpoint)), route);
                }
                counters.Total.Add(counter, now);
                route.Add(counter, now);
            }
        }

        /// <summary>Removes the least recently updated entry of a bounded statistics dictionary.</summary>
        /// <typeparam name="TKey">The key type.</typeparam>
        /// <typeparam name="TValue">The counter type.</typeparam>
        /// <param name="entries">The dictionary.</param>
        /// <param name="lastUpdated">Selects an entry's last update time.</param>
        /// <remarks>The caller must hold the statistics lock.</remarks>
        private static void EvictOldestLocked<TKey, TValue>(Dictionary<TKey, TValue> entries, Func<TValue, DateTimeOffset> lastUpdated)
            where TKey : notnull
        {
            var found = false;
            var oldest = default(TKey);
            var time = DateTimeOffset.MaxValue;
            foreach (var entry in entries)
            {
                var updated = lastUpdated(entry.Value);
                if (updated < time)
                {
                    found = true;
                    oldest = entry.Key;
                    time = updated;
                }
            }
            if (found)
            {
                entries.Remove(oldest!);
            }
        }
    }
}
