using System;
using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Shares the claimed nodes between the disjoint paths of one lookup and gives every path its own query budget, so a
    /// path captured by Sybil referrals cannot exhaust the queries of the honest paths.
    /// </summary>
    internal sealed class LookupBudget
    {
        /// <summary>Protects the claimed nodes and counters.</summary>
        private readonly object _gate = new object();
        /// <summary>The nodes claimed by any path.</summary>
        private readonly HashSet<string> _claimed = new HashSet<string>(StringComparer.Ordinal);
        /// <summary>The queries used by each path.</summary>
        private readonly int[] _used;
        /// <summary>The maximum queries of one path.</summary>
        private readonly int _limitPerPath;

        /// <summary>Creates a budget.</summary>
        /// <param name="limit">The maximum queried nodes of the whole lookup, divided between the paths.</param>
        /// <param name="paths">The number of paths.</param>
        internal LookupBudget(int limit, int paths)
        {
            _used = new int[paths];
            _limitPerPath = Math.Max(1, (limit + paths - 1) / paths);
        }

        /// <summary>Gets whether a path has used all of its queries.</summary>
        /// <param name="path">The path index.</param>
        /// <returns>Whether the path's budget is exhausted.</returns>
        internal bool Exhausted(int path)
        {
            lock (_gate)
            {
                return _used[path] >= _limitPerPath;
            }
        }

        /// <summary>Claims a node for a path.</summary>
        /// <param name="path">The path index.</param>
        /// <param name="nodeId">The node identifier.</param>
        /// <returns>Whether the node was unclaimed and the path's budget allowed another query.</returns>
        internal bool TryClaim(int path, string nodeId)
        {
            lock (_gate)
            {
                if (_used[path] >= _limitPerPath || !_claimed.Add(nodeId))
                {
                    return false;
                }
                _used[path]++;
                return true;
            }
        }

        /// <summary>Checks whether any path has claimed a node.</summary>
        /// <param name="nodeId">The node identifier.</param>
        /// <returns>Whether the node is claimed.</returns>
        internal bool IsClaimed(string nodeId)
        {
            lock (_gate)
            {
                return _claimed.Contains(nodeId);
            }
        }
    }
}
