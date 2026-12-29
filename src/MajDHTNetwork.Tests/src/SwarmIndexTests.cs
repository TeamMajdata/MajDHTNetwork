#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks the quotas, expiry and selection of the peers that announced content to a node.</summary>
    public sealed class SwarmIndexTests
    {
        /// <summary>Limits the peers of one swarm in total and per globally routed network, while known peers can renew their claims.</summary>
        [Fact]
        public void SwarmsAreLimitedInTotalAndPerNetwork()
        {
            var index = Create(maxSwarms: 4, TimeSpan.FromMinutes(1));
            var infoHash = NodeHash();
            var first = Announce(index, infoHash, "203.0.113.1");
            for (var host = 2; host <= SwarmIndex.MaxPeersPerNetwork; host++)
            {
                Announce(index, infoHash, "203.0.113." + host);
            }
            Assert.ThrowsAny<IOException>(() => Announce(index, infoHash, "203.0.113.200"));
            index.Announce(infoHash, first, IPAddress.Parse("203.0.113.1"));
            // Private networks are not limited, so they can fill the rest of the swarm.
            for (var host = SwarmIndex.MaxPeersPerNetwork; host < SwarmIndex.MaxPeersPerSwarm; host++)
            {
                Announce(index, infoHash, "192.168.1." + host);
            }
            Assert.ThrowsAny<IOException>(() => Announce(index, infoHash, "198.51.100.1"));
            var address = IPAddress.Parse("198.51.100.1");
            var rejected = DHTPeer.Create(new DHTIdentity(), address, 1000, 0);
            Assert.False(index.TryAnnounce(infoHash, rejected, address), "A full swarm must refuse the peer without an exception.");
            Assert.True(index.TryAnnounce(NodeHash(), rejected, address), "Another swarm must still have room.");
            Assert.Equal(SwarmIndex.MaxPeersPerSwarm, index.Peers(infoHash, 1000).Count);
        }

        /// <summary>Answers with random peers of a large swarm, so repeated answers reveal different ones.</summary>
        [Fact]
        public void AnswersNameRandomPeers()
        {
            var index = Create(maxSwarms: 1, TimeSpan.FromMinutes(1));
            var infoHash = NodeHash();
            for (var host = 1; host <= 40; host++)
            {
                Announce(index, infoHash, "10.0.0." + host);
            }
            var named = new HashSet<string>(StringComparer.Ordinal);
            for (var round = 0; round < 20; round++)
            {
                var peers = index.Peers(infoHash, 16);
                Assert.Equal(16, peers.Count);
                foreach (var peer in peers)
                {
                    named.Add(peer.NodeId);
                }
            }
            Assert.True(named.Count > 32, "Repeated answers must name most of the swarm.");
            Assert.Empty(index.Peers(NodeHash(), 16));
        }

        /// <summary>Combines the endpoints of repeated announcements over both transports.</summary>
        [Fact]
        public void RepeatedAnnouncementsCombineEndpoints()
        {
            var index = Create(maxSwarms: 1, TimeSpan.FromMinutes(1));
            var infoHash = NodeHash();
            var address = IPAddress.Parse("10.0.0.1");
            var contact = DHTContact.Create(new DHTIdentity());
            index.Announce(infoHash, DHTPeer.Observed(contact, DHTTransport.Tcp, new IPEndPoint(address, 1000)), address);
            index.Announce(infoHash, DHTPeer.Observed(contact, DHTTransport.Udp, new IPEndPoint(address, 2000)), address);
            var peer = Assert.Single(index.Peers(infoHash, 16));
            Assert.True(peer.WasObservedAt(DHTTransport.Tcp, new IPEndPoint(address, 1000)));
            Assert.True(peer.WasObservedAt(DHTTransport.Udp, new IPEndPoint(address, 2000)));
        }

        /// <summary>Forgets lapsed announcements and gives their room to new ones, without waiting for maintenance.</summary>
        /// <returns>Completion after the announcements lapsed.</returns>
        [Fact]
        public async Task LapsedAnnouncementsFreeTheirRoom()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var index = Create(maxSwarms: 1, TimeSpan.FromMilliseconds(300));
            var infoHash = NodeHash();
            Announce(index, infoHash, "10.0.0.1");
            Assert.ThrowsAny<IOException>(() => Announce(index, NodeHash(), "10.0.0.2"));
            await Task.Delay(TimeSpan.FromMilliseconds(400), deadline.Token);
            Assert.Empty(index.Peers(infoHash, 16));
            var next = NodeHash();
            Announce(index, next, "10.0.0.2");
            Assert.Single(index.Peers(next, 16));
        }

        /// <summary>Forgets a peer that leaves one swarm, and the swarm with its last peer.</summary>
        [Fact]
        public void RemovedPeersFreeTheirRoom()
        {
            var index = Create(maxSwarms: 1, TimeSpan.FromMinutes(1));
            var infoHash = NodeHash();
            var first = Announce(index, infoHash, "10.0.0.1");
            var second = Announce(index, infoHash, "10.0.0.2");
            index.Remove(NodeHash(), first.NodeId);
            index.Remove(infoHash, NodeHash());
            Assert.Equal(2, index.Peers(infoHash, 16).Count);
            index.Remove(infoHash, first.NodeId);
            Assert.Equal(second.NodeId, Assert.Single(index.Peers(infoHash, 16)).NodeId);
            index.Remove(infoHash, second.NodeId);
            Assert.Empty(index.Peers(infoHash, 16));
            Announce(index, NodeHash(), "10.0.0.3");
        }

        /// <summary>Creates an index of a node that was never started.</summary>
        /// <param name="maxSwarms">The maximum number of infohashes.</param>
        /// <param name="lifetime">The announcement lifetime.</param>
        /// <returns>The empty index.</returns>
        private static SwarmIndex Create(int maxSwarms, TimeSpan lifetime)
        {
            return new SwarmIndex(new NodeContext(new DHTNodeOptions { MaxSwarms = maxSwarms }.Snapshot(), new DHTIdentity()), lifetime);
        }

        /// <summary>Announces a new peer.</summary>
        /// <param name="index">The index.</param>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="address">The source address of the announcement.</param>
        /// <returns>The announced peer.</returns>
        private static DHTPeer Announce(SwarmIndex index, string infoHash, string address)
        {
            var source = IPAddress.Parse(address);
            var peer = DHTPeer.Create(new DHTIdentity(), source, 1000, 0);
            index.Announce(infoHash, peer, source);
            return peer;
        }
    }
}
