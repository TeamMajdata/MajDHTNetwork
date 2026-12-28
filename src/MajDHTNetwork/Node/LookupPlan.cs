using System;
using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds what the disjoint paths of one lookup share: its target, its limits and the nodes they claimed.</summary>
    internal sealed class LookupPlan
    {
        /// <summary>Protects the callbacks and the answer flag.</summary>
        private readonly object _gate = new object();
        /// <summary>The callbacks waiting for the first answer.</summary>
        private readonly List<Action> _onFirstAnswer = new List<Action>();
        /// <summary>Whether a node answered on any path.</summary>
        private bool _hasAnswer;

        /// <summary>Gets the routing identifier the lookup approaches.</summary>
        internal string RoutingId { get; }
        /// <summary>Gets the identifier of the node running the lookup, which never queries itself.</summary>
        internal string LocalNodeId { get; }
        /// <summary>Gets how many of the nearest usable nodes a path queries before it ends.</summary>
        internal int BucketSize { get; }
        /// <summary>Gets how many answering or not yet silent nodes a path queries at once.</summary>
        internal int Parallelism { get; }
        /// <summary>Gets the maximum referred nodes a path remembers.</summary>
        internal int MaxCandidates { get; }
        /// <summary>Gets how long a node may stay silent before a path goes on without it.</summary>
        internal TimeSpan SilenceLimit { get; }
        /// <summary>Gets the claimed nodes and the query budget of every path.</summary>
        internal LookupBudget Budget { get; }
        /// <summary>Gets whether a node answered on any path, after which no path waits for silent nodes any more.</summary>
        internal bool HasAnswer
        {
            get
            {
                lock (_gate)
                {
                    return _hasAnswer;
                }
            }
        }

        /// <summary>Creates the plan of one lookup.</summary>
        /// <param name="options">The validated options snapshot.</param>
        /// <param name="localNodeId">The identifier of the node running the lookup.</param>
        /// <param name="routingId">The routing identifier to approach.</param>
        /// <param name="paths">The number of disjoint paths.</param>
        /// <param name="silenceLimit">How long a node may stay silent before a path goes on without it.</param>
        internal LookupPlan(DHTNodeOptions options, string localNodeId, string routingId, int paths, TimeSpan silenceLimit)
        {
            RoutingId = routingId;
            LocalNodeId = localNodeId;
            BucketSize = options.BucketSize;
            Parallelism = options.LookupParallelism;
            MaxCandidates = options.MaxLookupQueries * 16;
            SilenceLimit = silenceLimit;
            Budget = new LookupBudget(options.MaxLookupQueries, paths);
        }

        /// <summary>Registers a callback for the first answer; paths register before any of them runs.</summary>
        /// <param name="callback">The callback, which must not block.</param>
        internal void OnFirstAnswer(Action callback)
        {
            lock (_gate)
            {
                _onFirstAnswer.Add(callback);
            }
        }

        /// <summary>Records an answer and wakes the paths that only wait for silent nodes.</summary>
        internal void ReportAnswer()
        {
            lock (_gate)
            {
                if (_hasAnswer)
                {
                    return;
                }
                _hasAnswer = true;
                foreach (var callback in _onFirstAnswer)
                {
                    callback();
                }
            }
        }
    }
}
