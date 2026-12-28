using System;
using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Limits the work this node does on behalf of peers with sliding-window quotas keyed by requester, target or network.</summary>
    internal sealed class ProbeQuota
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The sliding window in which uses count.</summary>
        private readonly TimeSpan _window;
        /// <summary>The recent uses of each quota key, oldest first.</summary>
        private readonly Dictionary<string, Queue<DateTimeOffset>> _probeQuotas = new Dictionary<string, Queue<DateTimeOffset>>();
        /// <summary>Gets the window of the node's quotas.</summary>
        internal static TimeSpan DefaultWindow { get; } = TimeSpan.FromMinutes(1);

        /// <summary>Creates quotas without uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="window">The sliding window in which uses count.</param>
        internal ProbeQuota(NodeContext context, TimeSpan window)
        {
            _context = context;
            _window = window;
        }

        /// <summary>Consumes one slot of a sliding-window quota.</summary>
        /// <param name="key">The quota key.</param>
        /// <param name="limit">The maximum uses per window.</param>
        /// <returns>Whether a slot was available.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal bool TakeProbeQuotaLocked(string key, int limit)
        {
            var now = DateTimeOffset.UtcNow;
            var empty = new List<string>();
            foreach (var entry in _probeQuotas)
            {
                while (entry.Value.Count != 0 && entry.Value.Peek() + _window <= now)
                {
                    entry.Value.Dequeue();
                }
                if (entry.Value.Count == 0)
                {
                    empty.Add(entry.Key);
                }
            }
            foreach (var stale in empty)
            {
                _probeQuotas.Remove(stale);
            }
            if (!_probeQuotas.TryGetValue(key, out var uses))
            {
                if (_probeQuotas.Count >= _context.Options.MaxNatRegistrations)
                {
                    return false;
                }
                uses = new Queue<DateTimeOffset>();
                _probeQuotas.Add(key, uses);
            }
            if (uses.Count >= limit)
            {
                return false;
            }
            uses.Enqueue(now);
            return true;
        }
    }
}
