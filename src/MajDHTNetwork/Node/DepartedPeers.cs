using System;
using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Remembers for a while which peers left a swarm, so that nodes that heard of them can be told. The caller passes the
    /// time, which must not run backwards, and holds a lock around every call.
    /// </summary>
    internal sealed class DepartedPeers
    {
        /// <summary>The maximum departures remembered for one infohash.</summary>
        internal const int MaxPerSwarm = 50;
        /// <summary>How long a departure is remembered.</summary>
        private readonly TimeSpan _lifetime;
        /// <summary>The maximum number of infohashes.</summary>
        private readonly int _maxSwarms;
        /// <summary>The departures by infohash, the oldest first; no list in it is empty.</summary>
        private readonly Dictionary<string, List<(string NodeId, TimeSpan LeftAt)>> _swarms =
            new Dictionary<string, List<(string NodeId, TimeSpan LeftAt)>>(StringComparer.Ordinal);

        /// <summary>Creates an empty record.</summary>
        /// <param name="lifetime">How long a departure is remembered.</param>
        /// <param name="maxSwarms">The maximum number of infohashes.</param>
        internal DepartedPeers(TimeSpan lifetime, int maxSwarms)
        {
            _lifetime = lifetime;
            _maxSwarms = maxSwarms;
        }

        /// <summary>Records that a peer left, in place of the oldest departure if there is no room.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="nodeId">The node identifier of the peer.</param>
        /// <param name="now">The current time.</param>
        internal void Add(string infoHash, string nodeId, TimeSpan now)
        {
            Remove(infoHash, nodeId);
            if (!_swarms.TryGetValue(infoHash, out var departures))
            {
                if (_swarms.Count >= _maxSwarms)
                {
                    return;
                }
                departures = new List<(string NodeId, TimeSpan LeftAt)>();
                _swarms.Add(infoHash, departures);
            }
            if (departures.Count >= MaxPerSwarm)
            {
                departures.RemoveAt(0);
            }
            departures.Add((nodeId, now));
        }

        /// <summary>Forgets the departure of a peer, for example because it came back.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="nodeId">The node identifier of the peer.</param>
        internal void Remove(string infoHash, string nodeId)
        {
            if (_swarms.TryGetValue(infoHash, out var departures))
            {
                departures.RemoveAll(departure => departure.NodeId == nodeId);
                if (departures.Count == 0)
                {
                    _swarms.Remove(infoHash);
                }
            }
        }

        /// <summary>Lists the peers that left a swarm.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="requesterId">The node identifier of the peer that asks, which is left out.</param>
        /// <param name="now">The current time.</param>
        /// <returns>The node identifiers, the latest departure first.</returns>
        internal List<string> List(string infoHash, string requesterId, TimeSpan now)
        {
            var result = new List<string>();
            if (_swarms.TryGetValue(infoHash, out var departures))
            {
                for (var index = departures.Count - 1; index >= 0; index--)
                {
                    var (nodeId, leftAt) = departures[index];
                    if (nodeId != requesterId && now - leftAt < _lifetime)
                    {
                        result.Add(nodeId);
                    }
                }
            }
            return result;
        }

        /// <summary>Removes departures that are no longer told.</summary>
        /// <param name="now">The current time.</param>
        internal void Prune(TimeSpan now)
        {
            var empty = new List<string>();
            foreach (var entry in _swarms)
            {
                entry.Value.RemoveAll(departure => now - departure.LeftAt >= _lifetime);
                if (entry.Value.Count == 0)
                {
                    empty.Add(entry.Key);
                }
            }
            foreach (var infoHash in empty)
            {
                _swarms.Remove(infoHash);
            }
        }
    }
}
