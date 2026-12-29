#nullable enable

using System;
using System.Collections.Generic;
using System.Net;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks at chosen times which routing distance buckets are due for a refresh and with which targets.</summary>
    public sealed class BucketActivityTests
    {
        /// <summary>How long a lookup keeps its bucket fresh in these tests.</summary>
        private static readonly TimeSpan s_interval = TimeSpan.FromMinutes(15);

        /// <summary>Chooses targets whose highest bit that differs from the own digest is the one of the bucket.</summary>
        [Fact]
        public void RandomTargetsFallIntoTheirBucket()
        {
            var self = Crypto.Random(32);
            for (var bucket = 0; bucket < 256; bucket++)
            {
                var targets = new HashSet<string>();
                for (var attempt = 0; attempt < 8; attempt++)
                {
                    var target = XorDistance.RandomInBucket(self, bucket);
                    targets.Add(target);
                    Assert.Equal(bucket, HighestDifference(self, target));
                    Assert.Equal(bucket, XorDistance.Bucket(self, Convert.FromHexString(target)));
                }
                // The nearest bucket holds a single identifier, larger ones practically never repeat.
                Assert.True(bucket == 0 ? targets.Count == 1 : bucket < 16 || targets.Count == 8, "Targets must be random within bucket " + bucket + ".");
            }
            Assert.Equal(-1, XorDistance.Bucket(self, self));
            Assert.Throws<ArgumentOutOfRangeException>(() => XorDistance.RandomInBucket(self, 256));
            Assert.Throws<ArgumentOutOfRangeException>(() => XorDistance.RandomInBucket(self, -1));
        }

        /// <summary>Names the buckets that never had a lookup, the farthest first, and leaves out those nearer than every peer.</summary>
        [Fact]
        public void BucketsWithoutLookupsAreDueDownToTheNearestPeers()
        {
            var self = Crypto.Random(32);
            var activity = Create(self);
            Assert.Empty(activity.DueTargets(Array.Empty<DHTPeer>(), TimeSpan.Zero));
            Assert.Equal(new[] { 255, 254, 253 }, Due(activity, self, new[] { PeerInBucket(self, 251), PeerInBucket(self, 253) }, TimeSpan.Zero));
            Assert.Equal(new[] { 255, 254, 253 }, Due(activity, self, new[] { PeerInBucket(self, 253), PeerInBucket(self, 251) }, TimeSpan.Zero));
            Assert.Equal(new[] { 255 }, Due(activity, self, new[] { PeerInBucket(self, 255) }, TimeSpan.Zero));
        }

        /// <summary>Leaves a bucket alone for the interval after a lookup and then names the longest neglected ones first.</summary>
        [Fact]
        public void LookupsKeepTheirBucketFreshForTheInterval()
        {
            var self = Crypto.Random(32);
            var activity = Create(self);
            var nearest = new[] { PeerInBucket(self, 252) };
            var start = TimeSpan.FromMinutes(1);
            activity.Record(XorDistance.RandomInBucket(self, 252), start);
            activity.Record(XorDistance.RandomInBucket(self, 254), start + TimeSpan.FromSeconds(1));
            activity.Record(XorDistance.RandomInBucket(self, 255), start + TimeSpan.FromSeconds(2));
            // The own identifier lies in no bucket.
            activity.Record(Crypto.Hex(self), start);
            Assert.Equal(new[] { 253 }, Due(activity, self, nearest, start + s_interval - TimeSpan.FromTicks(1)));
            Assert.Equal(new[] { 253, 252 }, Due(activity, self, nearest, start + s_interval));
            Assert.Equal(new[] { 253, 252, 254, 255 }, Due(activity, self, nearest, start + s_interval + TimeSpan.FromSeconds(2)));
            activity.Record(XorDistance.RandomInBucket(self, 252), start + s_interval);
            Assert.Equal(new[] { 253, 254, 255 }, Due(activity, self, nearest, start + s_interval + TimeSpan.FromSeconds(2)));
        }

        /// <summary>Names a limited number of buckets at once, so that one pass stays short, and the others afterwards.</summary>
        [Fact]
        public void OnePassNamesALimitedNumberOfBuckets()
        {
            var self = Crypto.Random(32);
            var activity = Create(self);
            var nearest = new[] { PeerInBucket(self, 246) };
            var first = activity.DueTargets(nearest, TimeSpan.Zero);
            Assert.Equal(BucketActivity.MaxDue, first.Count);
            foreach (var target in first)
            {
                activity.Record(target, TimeSpan.Zero);
            }
            Assert.Equal(new[] { 247, 246 }, Due(activity, self, nearest, TimeSpan.FromMinutes(5)));
        }

        /// <summary>Rejects refresh intervals outside the accepted range.</summary>
        [Fact]
        public void RefreshIntervalIsValidated()
        {
            Assert.Equal(TimeSpan.FromMinutes(15), new DHTNodeOptions().Snapshot().BucketRefreshInterval);
            foreach (var accepted in new[] { TimeSpan.FromSeconds(1), TimeSpan.FromHours(24) })
            {
                Assert.Equal(accepted, new DHTNodeOptions { BucketRefreshInterval = accepted }.Snapshot().BucketRefreshInterval);
            }
            foreach (var rejected in new[] { TimeSpan.Zero, TimeSpan.FromMilliseconds(999), TimeSpan.FromHours(25) })
            {
                Assert.ThrowsAny<ArgumentException>(() => new DHTNodeOptions { BucketRefreshInterval = rejected }.Snapshot());
            }
        }

        /// <summary>Creates a record without lookups.</summary>
        /// <param name="self">The own digest.</param>
        /// <returns>The record.</returns>
        private static BucketActivity Create(byte[] self)
        {
            return new BucketActivity(Crypto.Hex(self), s_interval);
        }

        /// <summary>Lists the due buckets in the order of their targets.</summary>
        /// <param name="activity">The record.</param>
        /// <param name="self">The own digest.</param>
        /// <param name="nearest">The nearest peers.</param>
        /// <param name="now">The time.</param>
        /// <returns>The buckets of the targets.</returns>
        private static List<int> Due(BucketActivity activity, byte[] self, IReadOnlyList<DHTPeer> nearest, TimeSpan now)
        {
            return activity.DueTargets(nearest, now).ConvertAll(target => HighestDifference(self, target));
        }

        /// <summary>Finds the highest differing bit of two digests independently of the production code.</summary>
        /// <param name="self">One digest.</param>
        /// <param name="target">The other digest as an identifier.</param>
        /// <returns>The bit position from 0 to 255.</returns>
        private static int HighestDifference(byte[] self, string target)
        {
            var left = new System.Numerics.BigInteger(self, isUnsigned: true, isBigEndian: true);
            var right = new System.Numerics.BigInteger(Convert.FromHexString(target), isUnsigned: true, isBigEndian: true);
            return (int)(left ^ right).GetBitLength() - 1;
        }

        /// <summary>Creates a peer whose digest lies in one of the farther distance buckets.</summary>
        /// <param name="self">The own digest, whose leading bytes are adjusted so that such a peer is found at once.</param>
        /// <param name="bucket">The bucket.</param>
        /// <returns>The peer.</returns>
        private static DHTPeer PeerInBucket(byte[] self, int bucket)
        {
            while (true)
            {
                var peer = DHTPeer.Create(new DHTIdentity(), IPAddress.Loopback, 1000, 0);
                if (HighestDifference(self, peer.NodeId) == bucket)
                {
                    return peer;
                }
            }
        }
    }
}
