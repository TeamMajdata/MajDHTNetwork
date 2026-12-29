#nullable enable

using System;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Verifies canonical XOR distance ordering, and the removal and replacement of routed contacts.</summary>
    public sealed class RoutingTests
    {
        /// <summary>The identities of the created peers by node identifier.</summary>
        private readonly Dictionary<string, DHTIdentity> _identities = new Dictionary<string, DHTIdentity>();

        /// <summary>Compares production pooled sorting with an independent XOR implementation.</summary>
        [Fact]
        public void ClosestPeersUseCanonicalXorOrderAndRemovalUpdatesCount()
        {
            var identity = new DHTIdentity();
            var routing = new KademliaDHTRoutingTable();
            // No bucket fills up, so no replacement takes the place of the removed contact.
            routing.Initialize(identity.NodeId, 20);
            var all = new List<DHTPeer>();
            for (var i = 0; i < 20; i++)
            {
                var peer = DHTPeer.Create(new DHTIdentity(), IPAddress.Loopback, 23000 + i, 0);
                all.Add(peer);
                routing.Observe(peer.Contact, peer.Endpoints[0]);
            }
            var target = Crypto.Hex(Crypto.Random(32));
            var nearest = routing.Closest(target, 512);
            Assert.NotEmpty(nearest);
            var expected = new List<DHTPeer>(nearest);
            expected.Sort((a, b) => string.CompareOrdinal(Xor(a.NodeId, target), Xor(b.NodeId, target)));
            for (var i = 0; i < nearest.Count; i++)
            {
                Assert.True(nearest[i].NodeId == expected[i].NodeId, "Pooled XOR sorting differs from canonical distance ordering.");
            }
            if (nearest.Count > 0)
            {
                for (var failure = 0; failure < 3; failure++)
                {
                    routing.ReportFailure(nearest[0].NodeId);
                }
                Assert.True(routing.Closest(target, 512).Count == nearest.Count - 1, "Sparse routing removal must update its count.");
            }
        }

        /// <summary>Keeps a contact through isolated failures and removes it after three in a row.</summary>
        [Fact]
        public void ContactsAreRemovedAfterThreeConsecutiveFailures()
        {
            var routing = new KademliaDHTRoutingTable();
            routing.Initialize(new DHTIdentity().NodeId, 8);
            var peer = DHTPeer.Create(new DHTIdentity(), IPAddress.Loopback, 23000, 0);
            routing.Observe(peer.Contact, peer.Endpoints[0]);
            routing.ReportFailure(peer.NodeId);
            routing.ReportFailure(peer.NodeId);
            routing.Observe(peer.Contact, peer.Endpoints[0]);
            routing.ReportFailure(peer.NodeId);
            routing.ReportFailure(peer.NodeId);
            // An inbound packet alone does not prove that the contact can be reached.
            routing.Observe(peer.Contact, null);
            Assert.Single(routing.Closest(peer.NodeId, 8));
            routing.ReportFailure(peer.NodeId);
            Assert.Empty(routing.Closest(peer.NodeId, 8));
        }

        /// <summary>Lets a newly verified contact displace a failing one from a full bucket but never a healthy one.</summary>
        [Fact]
        public void FullBucketsReplaceOnlyFailingContacts()
        {
            var local = new DHTIdentity();
            var routing = new KademliaDHTRoutingTable();
            routing.Initialize(local.NodeId, 2);
            var peers = FarthestPeers(local, "127.0.0.1", "127.0.0.1", "127.0.0.1", "127.0.0.1");
            routing.Observe(peers[0].Contact, peers[0].Endpoints[0]);
            routing.Observe(peers[1].Contact, peers[1].Endpoints[0]);
            routing.Observe(peers[2].Contact, peers[2].Endpoints[0]);
            Assert.DoesNotContain(routing.Closest(local.NodeId, 8), peer => peer.NodeId == peers[2].NodeId);
            routing.ReportFailure(peers[0].NodeId);
            routing.Observe(peers[3].Contact, peers[3].Endpoints[0]);
            var kept = routing.Closest(local.NodeId, 8);
            Assert.Equal(2, kept.Count);
            Assert.Contains(kept, peer => peer.NodeId == peers[1].NodeId);
            Assert.Contains(kept, peer => peer.NodeId == peers[3].NodeId);
        }

        /// <summary>Gives the places of removed contacts to the replacements verified last, each of which has one chance to answer.</summary>
        [Fact]
        public void ReplacementsTakeThePlacesOfRemovedContacts()
        {
            var local = new DHTIdentity();
            var routing = new KademliaDHTRoutingTable();
            routing.Initialize(local.NodeId, 2);
            var peers = FarthestPeers(local, "127.0.0.1", "127.0.0.1", "127.0.0.1", "127.0.0.1", "127.0.0.1");
            foreach (var peer in peers)
            {
                Observe(routing, peer);
            }
            // The third contact was verified again last, so the fourth one is the oldest replacement and has been dropped.
            Observe(routing, peers[2]);
            routing.Observe(peers[4].Contact, null);
            AssertRouted(routing, peers[0], peers[1]);
            Fail(routing, peers[0], 2);
            AssertRouted(routing, peers[0], peers[1]);
            Fail(routing, peers[0], 1);
            AssertRouted(routing, peers[1], peers[2]);
            Fail(routing, peers[2], 1);
            AssertRouted(routing, peers[1], peers[4]);
            // A replacement that answered is as good as any other contact.
            Observe(routing, peers[4]);
            Fail(routing, peers[4], 2);
            AssertRouted(routing, peers[1], peers[4]);
            Fail(routing, peers[4], 1);
            AssertRouted(routing, peers[1]);
        }

        /// <summary>Prefers a contact verified just now to a replacement that has not answered since it was promoted.</summary>
        [Fact]
        public void NewContactsDisplaceUnprovenReplacements()
        {
            var local = new DHTIdentity();
            var routing = new KademliaDHTRoutingTable();
            routing.Initialize(local.NodeId, 2);
            var peers = FarthestPeers(local, "127.0.0.1", "127.0.0.1", "127.0.0.1", "127.0.0.1");
            Observe(routing, peers[0]);
            Observe(routing, peers[1]);
            Observe(routing, peers[2]);
            Fail(routing, peers[0], 3);
            AssertRouted(routing, peers[1], peers[2]);
            Observe(routing, peers[3]);
            AssertRouted(routing, peers[1], peers[3]);
        }

        /// <summary>Forgets a replacement that fails and never keeps a contact that was not verified.</summary>
        [Fact]
        public void FailingAndUnverifiedContactsAreNoReplacements()
        {
            var local = new DHTIdentity();
            var routing = new KademliaDHTRoutingTable();
            routing.Initialize(local.NodeId, 1);
            var peers = FarthestPeers(local, "127.0.0.1", "127.0.0.1", "127.0.0.1");
            Observe(routing, peers[0]);
            Observe(routing, peers[1]);
            Fail(routing, peers[1], 1);
            routing.Observe(peers[2].Contact, null);
            Fail(routing, peers[0], 3);
            Assert.Empty(routing.Closest(local.NodeId, 8));
        }

        /// <summary>Applies the per-network limits to replacements when they are kept and when they are promoted.</summary>
        [Fact]
        public void ReplacementsRespectTheNetworkLimits()
        {
            var local = new DHTIdentity();
            var routing = new KademliaDHTRoutingTable(maxPerNetworkInBucket: 2);
            routing.Initialize(local.NodeId, 3);
            var peers = FarthestPeers(local, "203.0.113.1", "203.0.113.2", "198.51.100.1", "192.0.2.1", "203.0.113.3", "203.0.113.4", "203.0.113.5");
            foreach (var peer in peers)
            {
                Observe(routing, peer);
            }
            AssertRouted(routing, peers[0], peers[1], peers[2]);
            // Its network already has two places, so the replacement verified last has to wait.
            Fail(routing, peers[2], 3);
            AssertRouted(routing, peers[0], peers[1], peers[3]);
            Observe(routing, peers[3]);
            Fail(routing, peers[0], 3);
            AssertRouted(routing, peers[1], peers[3], peers[6]);
            Fail(routing, peers[1], 3);
            AssertRouted(routing, peers[3], peers[5], peers[6]);
            // The network had room for two replacements only, so its oldest one was dropped.
            Fail(routing, peers[5], 1);
            AssertRouted(routing, peers[3], peers[6]);
        }

        /// <summary>Counts a promoted replacement towards the limit of its network in the whole table.</summary>
        [Fact]
        public void ReplacementsRespectTheTableLimit()
        {
            var local = new DHTIdentity();
            var routing = new KademliaDHTRoutingTable(maxPerNetworkInBucket: 1, maxPerNetwork: 1);
            routing.Initialize(local.NodeId, 1);
            var peers = FarthestPeers(local, "198.51.100.1", "203.0.113.1");
            Observe(routing, peers[0]);
            Observe(routing, peers[1]);
            var near = PeerInHalf(local, isFarthest: false, "203.0.113.2", 23100);
            Observe(routing, near);
            Fail(routing, peers[0], 3);
            AssertRouted(routing, near);
        }

        /// <summary>Replaces contacts whose lease ended as soon as the table is asked, but not with an expired replacement.</summary>
        /// <returns>Completion after the leases ended.</returns>
        [Fact]
        public async Task ReplacementsTakeThePlacesOfExpiredContacts()
        {
            var local = new DHTIdentity();
            var routing = new KademliaDHTRoutingTable();
            routing.Initialize(local.NodeId, 2);
            var peers = FarthestPeers(local, "127.0.0.1", "127.0.0.1", "127.0.0.1", "127.0.0.1");
            var identities = new[] { _identities[peers[0].NodeId], _identities[peers[3].NodeId] };
            var expiring = Array.ConvertAll(identities, identity => DHTContact.Create(identity, Array.Empty<DHTTraversalNode>(), TimeSpan.FromSeconds(2)));
            routing.Observe(expiring[0], peers[0].Endpoints[0]);
            Observe(routing, peers[1]);
            Observe(routing, peers[2]);
            routing.Observe(expiring[1], peers[3].Endpoints[0]);
            AssertRouted(routing, peers[0], peers[1]);
            while (!expiring[0].IsExpired || !expiring[1].IsExpired)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(50), TestContext.Current.CancellationToken);
            }
            AssertRouted(routing, peers[1], peers[2]);
        }

        /// <summary>Records that a peer answered at its endpoint.</summary>
        /// <param name="routing">The routing table.</param>
        /// <param name="peer">The peer.</param>
        private static void Observe(KademliaDHTRoutingTable routing, DHTPeer peer)
        {
            routing.Observe(peer.Contact, peer.Endpoints[0]);
        }

        /// <summary>Reports failures in a row.</summary>
        /// <param name="routing">The routing table.</param>
        /// <param name="peer">The failing peer.</param>
        /// <param name="count">The number of failures.</param>
        private static void Fail(KademliaDHTRoutingTable routing, DHTPeer peer, int count)
        {
            for (var failure = 0; failure < count; failure++)
            {
                routing.ReportFailure(peer.NodeId);
            }
        }

        /// <summary>Checks which peers the table returns in any order.</summary>
        /// <param name="routing">The routing table.</param>
        /// <param name="expected">The expected peers.</param>
        private static void AssertRouted(KademliaDHTRoutingTable routing, params DHTPeer[] expected)
        {
            var routed = new HashSet<string>();
            foreach (var peer in routing.Closest(NodeHash(), 1000))
            {
                routed.Add(peer.NodeId);
            }
            Assert.Equal(new HashSet<string>(Array.ConvertAll(expected, peer => peer.NodeId)), routed);
        }

        /// <summary>Creates peers that share the farthest bucket.</summary>
        /// <param name="local">The identity that owns the table.</param>
        /// <param name="addresses">The address of each peer.</param>
        /// <returns>The peers in the order of their addresses.</returns>
        private List<DHTPeer> FarthestPeers(DHTIdentity local, params string[] addresses)
        {
            var peers = new List<DHTPeer>();
            foreach (var address in addresses)
            {
                peers.Add(PeerInHalf(local, isFarthest: true, address, 23000 + peers.Count));
            }
            return peers;
        }

        /// <summary>Creates a peer in the farthest bucket, which holds the identifiers whose first bit differs, or in a nearer one.</summary>
        /// <param name="local">The identity that owns the table.</param>
        /// <param name="isFarthest">Whether to choose the farthest bucket.</param>
        /// <param name="address">The address of the peer.</param>
        /// <param name="port">The TCP port of the peer.</param>
        /// <returns>The peer.</returns>
        private DHTPeer PeerInHalf(DHTIdentity local, bool isFarthest, string address, int port)
        {
            while (true)
            {
                var identity = new DHTIdentity();
                var isDifferent = ((Convert.FromHexString(identity.NodeId)[0] ^ Convert.FromHexString(local.NodeId)[0]) & 0x80) != 0;
                if (isDifferent == isFarthest)
                {
                    _identities.Add(identity.NodeId, identity);
                    return DHTPeer.Create(identity, IPAddress.Parse(address), port, 0);
                }
            }
        }

        /// <summary>Computes a simple independent XOR ordering for the routing regression.</summary>
        /// <param name="a">The first canonical identifier.</param>
        /// <param name="b">The second canonical identifier.</param>
        /// <returns>The XOR identifier.</returns>
        private static string Xor(string a, string b)
        {
            var left = Convert.FromHexString(a);
            var right = Convert.FromHexString(b);
            for (var i = 0; i < left.Length; i++)
            {
                left[i] ^= right[i];
            }
            return Convert.ToHexString(left);
        }
    }
}
