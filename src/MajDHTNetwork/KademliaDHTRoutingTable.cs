using System;
using System.Buffers;
using System.Collections.Generic;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>
    /// The default routing table: bounded Kademlia XOR buckets with lazy allocation, replacements for failing contacts, pooled
    /// nearest-peer snapshots and per-network admission limits that stop one operator network from filling the table with Sybil
    /// identities.
    /// </summary>
    public sealed class KademliaDHTRoutingTable : IDHTRoutingTable
    {
        /// <summary>Protects the buckets.</summary>
        private readonly object _gate = new object();
        /// <summary>The sparse distance buckets, created with their first contact.</summary>
        private readonly RoutingBucket?[] _buckets = new RoutingBucket?[XorDistance.BucketCount];
        /// <summary>The maximum contacts from one globally routed network in a bucket.</summary>
        private readonly int _maxPerNetworkInBucket;
        /// <summary>The maximum contacts from one globally routed network in the whole table.</summary>
        private readonly int _maxPerNetwork;
        /// <summary>The local routing digest, or null before initialization.</summary>
        private byte[]? _self;
        /// <summary>The per-bucket capacity.</summary>
        private int _capacity;

        /// <summary>Creates an unbound table.</summary>
        /// <param name="maxPerNetworkInBucket">
        /// The maximum contacts whose admission addresses share one IPv4 /24 or IPv6 /32 in a bucket, from 1; loopback, private
        /// and link-local addresses are not limited.
        /// </param>
        /// <param name="maxPerNetwork">The maximum contacts from one such network in the whole table, from 1.</param>
        /// <exception cref="ArgumentOutOfRangeException">A limit is below one.</exception>
        public KademliaDHTRoutingTable(int maxPerNetworkInBucket = 2, int maxPerNetwork = 10)
        {
            if (maxPerNetworkInBucket < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(maxPerNetworkInBucket));
            }
            if (maxPerNetwork < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(maxPerNetwork));
            }
            _maxPerNetworkInBucket = maxPerNetworkInBucket;
            _maxPerNetwork = maxPerNetwork;
        }

        /// <inheritdoc />
        /// <exception cref="ArgumentException">The node identifier or bucket size is invalid.</exception>
        public void Initialize(string localNodeId, int bucketSize)
        {
            if (bucketSize < 1)
            {
                throw new ArgumentException("A routing bucket must hold at least one contact.", nameof(bucketSize));
            }
            var self = Crypto.ParseHash(localNodeId);
            lock (_gate)
            {
                if (_self != null)
                {
                    throw new InvalidOperationException("The routing table is already bound to a node.");
                }
                _self = self;
                _capacity = bucketSize;
            }
        }

        /// <summary>Finds the distance bucket of a node.</summary>
        /// <param name="id">The remote node digest.</param>
        /// <returns>The distance bucket, or minus one for self.</returns>
        /// <exception cref="InvalidOperationException">The table has not been initialized.</exception>
        private int Bucket(ReadOnlySpan<byte> id)
        {
            var self = _self ?? throw new InvalidOperationException("The routing table has not been initialized.");
            return XorDistance.Bucket(self, id);
        }

        /// <summary>
        /// Refreshes a known contact and merges a newly observed endpoint, or admits a new contact at an observed endpoint when
        /// its bucket has room and its network is below the per-bucket and per-table limits. A full bucket only makes room by
        /// dropping the contact that failed most often in a row; contacts without failures are never displaced. A new contact
        /// that finds only such contacts is kept as a replacement.
        /// </summary>
        /// <param name="contact">The authenticated contact.</param>
        /// <param name="observed">The endpoint this node exchanged an authenticated packet with, or null to refresh only.</param>
        /// <exception cref="InvalidOperationException">The table has not been initialized.</exception>
        public void Observe(DHTContact contact, DHTEndpoint? observed)
        {
            var index = Bucket(contact.NodeHash);
            if (index < 0 || contact.IsExpired)
            {
                return;
            }
            lock (_gate)
            {
                var bucket = _buckets[index];
                if (bucket == null)
                {
                    if (observed == null)
                    {
                        return;
                    }
                    bucket = new RoutingBucket(_capacity, _maxPerNetworkInBucket, HasNetworkRoomLocked);
                    _buckets[index] = bucket;
                }
                bucket.Observe(contact, observed);
            }
        }

        /// <summary>Checks the per-table network limit for a new admission address.</summary>
        /// <param name="address">The globally routed admission address.</param>
        /// <returns>Whether the network may add another contact to the table.</returns>
        /// <remarks>The caller must hold the table lock.</remarks>
        private bool HasNetworkRoomLocked(IPAddress address)
        {
            var total = 0;
            foreach (var bucket in _buckets)
            {
                if (bucket != null)
                {
                    total += bucket.CountNetwork(address);
                }
            }
            return total < _maxPerNetwork;
        }

        /// <summary>
        /// Counts a failure of a known contact. After three in a row, the most recently verified replacement of its bucket takes
        /// its place; as replacements may have gone offline meanwhile, one that fails before it answered is removed at once.
        /// </summary>
        /// <param name="nodeId">The canonical peer ID.</param>
        /// <exception cref="InvalidOperationException">The table has not been initialized.</exception>
        public void ReportFailure(string nodeId)
        {
            Span<byte> id = stackalloc byte[Crypto.DigestLength];
            Crypto.ParseHash(nodeId, id);
            var index = Bucket(id);
            if (index < 0)
            {
                return;
            }
            lock (_gate)
            {
                _buckets[index]?.ReportFailure(nodeId);
            }
        }

        /// <summary>Returns the nearest live peers using pooled sorting storage.</summary>
        /// <param name="routingId">The canonical target ID.</param>
        /// <param name="count">The maximum results.</param>
        /// <returns>An owned small peer list.</returns>
        public IReadOnlyList<DHTPeer> Closest(string routingId, int count)
        {
            var comparer = new XorDistanceComparer(routingId);
            DHTPeer[] entries;
            var length = 0;
            lock (_gate)
            {
                foreach (var bucket in _buckets)
                {
                    if (bucket != null)
                    {
                        bucket.RemoveExpired();
                        length += bucket.Entries.Count;
                    }
                }
                if (length == 0)
                {
                    return new List<DHTPeer>();
                }
                entries = ArrayPool<DHTPeer>.Shared.Rent(length);
                length = 0;
                foreach (var bucket in _buckets)
                {
                    if (bucket == null)
                    {
                        continue;
                    }
                    for (var i = 0; i < bucket.Entries.Count; i++)
                    {
                        entries[length++] = bucket.Entries[i].Peer;
                    }
                }
            }
            try
            {
                Array.Sort(entries, 0, length, comparer);
                var result = new List<DHTPeer>(Math.Max(0, Math.Min(count, length)));
                for (var i = 0; i < Math.Min(count, length); i++)
                {
                    result.Add(entries[i]);
                }
                return result;
            }
            finally
            {
                ArrayPool<DHTPeer>.Shared.Return(entries, clearArray: true);
            }
        }
    }
}
