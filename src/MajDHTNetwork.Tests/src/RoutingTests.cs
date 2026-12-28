#nullable enable

using System;
using System.Collections.Generic;
using System.Net;
using MajDHTNetwork.Protocol;
using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>Verifies sparse routing removal and canonical XOR distance ordering.</summary>
    public sealed class RoutingTests
    {
        /// <summary>Compares production pooled sorting with an independent XOR implementation.</summary>
        [Fact]
        public void ClosestPeersUseCanonicalXorOrderAndRemovalUpdatesCount()
        {
            var identity = new DHTIdentity();
            var routing = new KademliaDHTRoutingTable();
            routing.Initialize(identity.NodeId, 2);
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
            // Identifiers whose first bit differs from the local one share the farthest bucket.
            var peers = new List<DHTPeer>();
            while (peers.Count < 4)
            {
                var peer = DHTPeer.Create(new DHTIdentity(), IPAddress.Loopback, 23000 + peers.Count, 0);
                if (((Convert.FromHexString(peer.NodeId)[0] ^ Convert.FromHexString(local.NodeId)[0]) & 0x80) != 0)
                {
                    peers.Add(peer);
                }
            }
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
