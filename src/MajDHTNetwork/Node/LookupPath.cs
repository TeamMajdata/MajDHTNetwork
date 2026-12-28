using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Walks one path of a lookup towards its target with a sliding window of queries: every answer immediately makes room for
    /// the next query, and a node that stays silent stops counting, so it delays the path only for the silence limit.
    /// </summary>
    internal sealed class LookupPath
    {
        /// <summary>The target, limits and claims shared with the other paths.</summary>
        private readonly LookupPlan _plan;
        /// <summary>The index of this path in the budget.</summary>
        private readonly int _path;
        /// <summary>Asks one node; failures of the node are a null reply.</summary>
        private readonly Func<LookupQuery, Task<LookupResult?>> _ask;
        /// <summary>The node lifetime, which bounds every query.</summary>
        private readonly CancellationToken _lifetime;
        /// <summary>The known nodes that have not failed.</summary>
        private readonly Dictionary<string, DHTPeer> _candidates = new Dictionary<string, DHTPeer>(StringComparer.Ordinal);
        /// <summary>The nodes that answered.</summary>
        private readonly HashSet<string> _responsive = new HashSet<string>(StringComparer.Ordinal);
        /// <summary>The queried nodes that exceeded the silence limit and have not answered since.</summary>
        private readonly HashSet<string> _silent = new HashSet<string>(StringComparer.Ordinal);
        /// <summary>The providers named by the answers.</summary>
        private readonly Dictionary<string, DHTPeer> _providers = new Dictionary<string, DHTPeer>(StringComparer.Ordinal);
        /// <summary>The queries without a reply.</summary>
        private readonly List<LookupQuery> _pending = new List<LookupQuery>();
        /// <summary>Signals every ended query.</summary>
        private readonly SemaphoreSlim _progress = new SemaphoreSlim(0);
        /// <summary>The newest matching publication.</summary>
        private DHTRecord? _record;

        /// <summary>Gets the queries that were still unanswered when the path ended, which the caller keeps or abandons.</summary>
        internal IReadOnlyList<LookupQuery> Unanswered => _pending;

        /// <summary>Creates a path.</summary>
        /// <param name="plan">The target, limits and claims shared with the other paths.</param>
        /// <param name="path">The index of this path in the budget.</param>
        /// <param name="seeds">The path's initial contacts.</param>
        /// <param name="ask">Asks one node; failures of the node are a null reply.</param>
        /// <param name="lifetime">The node lifetime, which bounds every query.</param>
        internal LookupPath(LookupPlan plan, int path, IReadOnlyList<DHTPeer> seeds, Func<LookupQuery, Task<LookupResult?>> ask,
            CancellationToken lifetime)
        {
            _plan = plan;
            _path = path;
            _ask = ask;
            _lifetime = lifetime;
            foreach (var peer in seeds)
            {
                _candidates[peer.NodeId] = peer;
            }
            plan.OnFirstAnswer(() => _progress.Release());
        }

        /// <summary>
        /// Queries ever closer nodes until the nearest usable ones have answered. Silent nodes hold the path only while nobody
        /// has answered on any path yet.
        /// </summary>
        /// <param name="cancellationToken">The lookup lifetime.</param>
        /// <returns>The path's responsive nearest contacts, best record and providers.</returns>
        /// <exception cref="InvalidDataException">A publisher signed conflicting content at the same revision.</exception>
        /// <exception cref="OperationCanceledException">The lookup was cancelled.</exception>
        internal async Task<LookupResult> RunAsync(CancellationToken cancellationToken)
        {
            try
            {
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _lifetime.ThrowIfCancellationRequested();
                    AbsorbReplies();
                    StartQueries();
                    var active = CountActive();
                    if (active == 0 && (_pending.Count == 0 || _plan.HasAnswer))
                    {
                        break;
                    }
                    await _progress.WaitAsync(active == 0 ? Timeout.InfiniteTimeSpan : UntilNextSilence(), cancellationToken).ConfigureAwait(false);
                }
            }
            catch
            {
                foreach (var query in _pending)
                {
                    query.Abandon();
                }
                _pending.Clear();
                throw;
            }
            var closest = new List<DHTPeer>();
            foreach (var candidate in _candidates.Values)
            {
                if (_responsive.Contains(candidate.NodeId))
                {
                    closest.Add(candidate);
                }
            }
            return new LookupResult(closest, _record, new List<DHTPeer>(_providers.Values));
        }

        /// <summary>Takes over the replies that arrived and marks the nodes that became silent.</summary>
        /// <exception cref="InvalidDataException">A publisher signed conflicting content at the same revision.</exception>
        private void AbsorbReplies()
        {
            for (var index = _pending.Count - 1; index >= 0; index--)
            {
                var query = _pending[index];
                var nodeId = query.Peer.NodeId;
                if (!query.Reply.IsCompleted)
                {
                    if (query.Silence >= _plan.SilenceLimit)
                    {
                        _silent.Add(nodeId);
                    }
                    continue;
                }
                _pending.RemoveAt(index);
                _silent.Remove(nodeId);
                var reply = query.Reply.GetAwaiter().GetResult();
                if (reply == null)
                {
                    _candidates.Remove(nodeId);
                }
                else
                {
                    _responsive.Add(nodeId);
                    _plan.ReportAnswer();
                    Absorb(reply);
                }
            }
        }

        /// <summary>Merges one answer into the path.</summary>
        /// <param name="reply">The validated answer.</param>
        /// <exception cref="InvalidDataException">A publisher signed conflicting content at the same revision.</exception>
        private void Absorb(LookupResult reply)
        {
            foreach (var peer in reply.Peers)
            {
                var isOwnedByPath = peer.NodeId != _plan.LocalNodeId
                    && (!_plan.Budget.IsClaimed(peer.NodeId) || _responsive.Contains(peer.NodeId));
                var isKnown = _candidates.TryGetValue(peer.NodeId, out var existing);
                var fitsCandidates = isOwnedByPath && (isKnown || _candidates.Count < _plan.MaxCandidates);
                if (fitsCandidates && (!isKnown || peer.Sequence > existing!.Sequence))
                {
                    _candidates[peer.NodeId] = peer;
                }
            }
            if (reply.Record != null)
            {
                _record = ContentIndex.Newer(_record, reply.Record);
            }
            foreach (var provider in reply.Providers)
            {
                if (_providers.Count < _plan.MaxCandidates)
                {
                    _providers[provider.NodeId] = provider;
                }
            }
        }

        /// <summary>Queries the nearest usable nodes that no path has queried until the window is full.</summary>
        private void StartQueries()
        {
            var room = _plan.Parallelism - CountActive();
            if (room <= 0 || _plan.Budget.Exhausted(_path))
            {
                return;
            }
            var nearest = new List<DHTPeer>(_candidates.Count);
            foreach (var candidate in _candidates.Values)
            {
                if (!_silent.Contains(candidate.NodeId))
                {
                    nearest.Add(candidate);
                }
            }
            XorDistanceComparer.Sort(nearest, _plan.RoutingId);
            for (var index = 0; index < nearest.Count && index < _plan.BucketSize && room > 0; index++)
            {
                // A node claimed by another path is never queried again, which keeps the paths disjoint.
                if (!_plan.Budget.TryClaim(_path, nearest[index].NodeId))
                {
                    continue;
                }
                var query = new LookupQuery(nearest[index], _lifetime);
                query.Start(_ask);
                _pending.Add(query);
                room--;
                query.Reply.ContinueWith(_ => _progress.Release(), CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
            }
        }

        /// <summary>Counts the pending queries whose nodes are not silent.</summary>
        /// <returns>The count.</returns>
        private int CountActive()
        {
            var active = 0;
            foreach (var query in _pending)
            {
                if (!_silent.Contains(query.Peer.NodeId))
                {
                    active++;
                }
            }
            return active;
        }

        /// <summary>Computes when the next pending node becomes silent; a query waiting for a slot is looked at again after the limit.</summary>
        /// <returns>The time to wait at most for an answer.</returns>
        private TimeSpan UntilNextSilence()
        {
            var shortest = _plan.SilenceLimit;
            foreach (var query in _pending)
            {
                var remaining = _plan.SilenceLimit - query.Silence;
                if (!_silent.Contains(query.Peer.NodeId) && remaining < shortest)
                {
                    shortest = remaining;
                }
            }
            // One extra millisecond keeps a timer that fires early from spinning at the limit.
            return (shortest > TimeSpan.Zero ? shortest : TimeSpan.Zero) + TimeSpan.FromMilliseconds(1);
        }
    }
}
