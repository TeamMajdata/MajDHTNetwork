#nullable enable

using System;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks which of the peers a node met it names to other peers of a swarm.</summary>
    public sealed class RecentSwarmPeersTests
    {
        /// <summary>The infohash of the swarm.</summary>
        private readonly string _infoHash = NodeHash();

        /// <summary>Names the peers of the requested swarm only, and never the requester itself.</summary>
        [Fact]
        public void PeersAreNamedToOthersOfTheirSwarm()
        {
            var recent = Create(TimeSpan.FromMinutes(1));
            var first = Record(recent, "10.0.0.1");
            var second = Record(recent, "10.0.0.2");
            Assert.Equal(second.NodeId, Assert.Single(recent.Select(_infoHash, first.NodeId)).NodeId);
            var named = Assert.Single(recent.Select(_infoHash, second.NodeId));
            Assert.Equal(first.NodeId, named.NodeId);
            Assert.True(named.SameEndpoints(first), "A peer must be named at the endpoint where it was met.");
            Assert.Equal(2, recent.Select(_infoHash, NodeHash()).Count);
            Assert.Empty(recent.Select(NodeHash(), first.NodeId));
        }

        /// <summary>Names no more peers than one list holds.</summary>
        [Fact]
        public void LongListsAreCutOff()
        {
            var recent = Create(TimeSpan.FromMinutes(1));
            for (var host = 1; host <= PeerList.MaxPeers + 5; host++)
            {
                Record(recent, "10.0.0." + host);
            }
            Assert.Equal(PeerList.MaxPeers, recent.Select(_infoHash, NodeHash()).Count);
        }

        /// <summary>Leaves out a contact that a receiver with a fast clock could already consider expired.</summary>
        [Fact]
        public void ContactsAboutToExpireAreNotNamed()
        {
            var recent = Create(TimeSpan.FromMinutes(1));
            var address = IPAddress.Parse("10.0.0.1");
            foreach (var minutes in new[] { 4, 6 })
            {
                var contact = DHTContact.Create(new DHTIdentity(), Array.Empty<DHTTraversalNode>(), TimeSpan.FromMinutes(minutes));
                recent.Record(_infoHash, new DHTPeer(contact, new[] { new DHTEndpoint(address, 1000, 0) }), address);
            }
            var named = Assert.Single(recent.Select(_infoHash, NodeHash()));
            Assert.True(named.ExpiresAt - DateTimeOffset.UtcNow > TimeSpan.FromMinutes(5));
        }

        /// <summary>Names a peer that was only reached over a punched path if others can punch a path to it as well.</summary>
        [Fact]
        public void PeersWithoutEndpointsNeedHints()
        {
            var recent = Create(TimeSpan.FromMinutes(1));
            var address = IPAddress.Parse("10.0.0.1");
            var traversal = DHTPeer.Create(new DHTIdentity(), address, 1000, 0);
            var hinted = DHTContact.Create(new DHTIdentity(), new[] { DHTTraversalNode.FromPeer(traversal)! });
            recent.Record(_infoHash, new DHTPeer(DHTContact.Create(new DHTIdentity()), Array.Empty<DHTEndpoint>()), address);
            recent.Record(_infoHash, new DHTPeer(hinted, Array.Empty<DHTEndpoint>()), address);
            var named = Assert.Single(recent.Select(_infoHash, NodeHash()));
            Assert.Equal(hinted.NodeId, named.NodeId);
            Assert.Empty(named.Endpoints);
        }

        /// <summary>Stops naming a peer some time after the last exchange with it.</summary>
        /// <returns>Completion after the peer was forgotten.</returns>
        [Fact]
        public async Task PeersAreForgotten()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var recent = Create(TimeSpan.FromMilliseconds(300));
            Record(recent, "10.0.0.1");
            await Task.Delay(TimeSpan.FromMilliseconds(400), deadline.Token);
            Assert.Empty(recent.Select(_infoHash, NodeHash()));
        }

        /// <summary>Creates the record of a node that was never started.</summary>
        /// <param name="lifetime">How long a peer is named.</param>
        /// <returns>The empty record.</returns>
        private static RecentSwarmPeers Create(TimeSpan lifetime)
        {
            return new RecentSwarmPeers(new NodeContext(new DHTNodeOptions().Snapshot(), new DHTIdentity()), lifetime);
        }

        /// <summary>Records a new peer of the swarm.</summary>
        /// <param name="recent">The record.</param>
        /// <param name="address">The address of the peer.</param>
        /// <returns>The peer.</returns>
        private DHTPeer Record(RecentSwarmPeers recent, string address)
        {
            var source = IPAddress.Parse(address);
            var peer = DHTPeer.Create(new DHTIdentity(), source, 1000, 0);
            recent.Record(_infoHash, peer, source);
            return peer;
        }
    }
}
