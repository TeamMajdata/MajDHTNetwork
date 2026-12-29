using System;
using System.Collections.Generic;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Remembers when this node last looked up a target in each distance bucket, and names the buckets that are due for a
    /// refresh. Only its own lookups count, so other nodes cannot keep a bucket from being refreshed by sending requests.
    /// </summary>
    /// <remarks>The caller supplies the time; instances are thread-safe.</remarks>
    internal sealed class BucketActivity
    {
        /// <summary>The most buckets named at once.</summary>
        internal const int MaxDue = 8;
        /// <summary>Protects the times.</summary>
        private readonly object _gate = new object();
        /// <summary>The digest of this node.</summary>
        private readonly byte[] _self;
        /// <summary>How long a lookup keeps its bucket fresh.</summary>
        private readonly TimeSpan _interval;
        /// <summary>The time of the last lookup in each bucket, or null before the first one.</summary>
        private readonly TimeSpan?[] _lookups = new TimeSpan?[XorDistance.BucketCount];

        /// <summary>Creates a record without lookups.</summary>
        /// <param name="nodeId">The identifier of this node.</param>
        /// <param name="interval">How long a lookup keeps its bucket fresh.</param>
        internal BucketActivity(string nodeId, TimeSpan interval)
        {
            _self = Crypto.ParseHash(nodeId);
            _interval = interval;
        }

        /// <summary>Records a lookup.</summary>
        /// <param name="target">The canonical target identifier.</param>
        /// <param name="now">The time on a clock that never runs backwards.</param>
        internal void Record(string target, TimeSpan now)
        {
            Span<byte> digest = stackalloc byte[Crypto.DigestLength];
            Crypto.ParseHash(target, digest);
            var bucket = XorDistance.Bucket(_self, digest);
            if (bucket < 0)
            {
                return;
            }
            lock (_gate)
            {
                _lookups[bucket] = now;
            }
        }

        /// <summary>
        /// Chooses a random target in each bucket that is due, at most <see cref="MaxDue"/> of them: first those that never had
        /// a lookup, then those whose last one is the longest ago. Buckets nearer than all given peers are left out, because
        /// the lookup of this node's own identifier covers them.
        /// </summary>
        /// <param name="nearest">The peers nearest to this node.</param>
        /// <param name="now">The time on a clock that never runs backwards.</param>
        /// <returns>The canonical targets to look up; empty without peers.</returns>
        internal List<string> DueTargets(IReadOnlyList<DHTPeer> nearest, TimeSpan now)
        {
            var due = new List<(int Bucket, TimeSpan? Lookup)>();
            var first = FarthestBucket(nearest);
            lock (_gate)
            {
                for (var bucket = first; bucket < XorDistance.BucketCount; bucket++)
                {
                    var lookup = _lookups[bucket];
                    if (lookup == null || now - lookup.Value >= _interval)
                    {
                        due.Add((bucket, lookup));
                    }
                }
            }
            due.Sort(Compare);
            var targets = new List<string>();
            foreach (var (bucket, _) in due)
            {
                if (targets.Count == MaxDue)
                {
                    break;
                }
                targets.Add(XorDistance.RandomInBucket(_self, bucket));
            }
            return targets;
        }

        /// <summary>Finds the farthest bucket that holds one of some peers.</summary>
        /// <param name="peers">The peers.</param>
        /// <returns>The bucket, or <see cref="XorDistance.BucketCount"/> without peers.</returns>
        private int FarthestBucket(IReadOnlyList<DHTPeer> peers)
        {
            if (peers.Count == 0)
            {
                return XorDistance.BucketCount;
            }
            var farthest = 0;
            foreach (var peer in peers)
            {
                farthest = Math.Max(farthest, XorDistance.Bucket(_self, peer.NodeHash));
            }
            return farthest;
        }

        /// <summary>Orders due buckets by the time of their last lookup, those without one first and farther ones first among equals.</summary>
        /// <param name="first">One bucket and its last lookup.</param>
        /// <param name="second">Another bucket and its last lookup.</param>
        /// <returns>A negative number when the first one comes first, a positive one otherwise.</returns>
        private static int Compare((int Bucket, TimeSpan? Lookup) first, (int Bucket, TimeSpan? Lookup) second)
        {
            var byLookup = Nullable.Compare(first.Lookup, second.Lookup);
            return byLookup != 0 ? byLookup : second.Bucket.CompareTo(first.Bucket);
        }
    }
}
