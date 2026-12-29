#nullable enable

using System;
using System.Collections.Generic;
using System.Net;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks which peers a download requests blocks from.</summary>
    public sealed class SwarmSchedulerTests
    {
        /// <summary>The number of blocks of the downloaded content.</summary>
        private const int BlockCount = 16;
        /// <summary>The node identifier of the peer that introduces others, unless a test needs several.</summary>
        private static readonly string IntroducerId = NodeHash();
        /// <summary>The loss rates by node identifier.</summary>
        private readonly Dictionary<string, double> _lossRates = new Dictionary<string, double>();

        /// <summary>This node comes first, then the peer that loses the fewest packets, each within its limit of requests.</summary>
        [Fact]
        public void BetterPeersComeFirstWithinTheirLimits()
        {
            var scheduler = Scheduler(5, 2);
            var lossy = AddComplete(scheduler);
            var clean = AddComplete(scheduler);
            _lossRates[lossy.NodeId] = 0.5;
            var self = Peer();
            scheduler.AddLocal(self, Bitfield.Full(BlockCount));
            var asked = new List<string>();
            while (scheduler.TryLease() is BlockLease lease)
            {
                asked.Add(lease.Peer.NodeId);
            }
            Assert.Equal(new[] { self.NodeId, self.NodeId, clean.NodeId, clean.NodeId, lossy.NodeId }, asked);
        }

        /// <summary>Equally good peers take turns.</summary>
        [Fact]
        public void EqualPeersTakeTurns()
        {
            var scheduler = Scheduler(8, 2);
            var first = AddComplete(scheduler);
            var second = AddComplete(scheduler);
            for (var round = 0; round < 3; round++)
            {
                foreach (var expected in new[] { first, second })
                {
                    var lease = scheduler.TryLease()!.Value;
                    Assert.Same(expected, lease.Peer);
                    Assert.True(scheduler.Finish(lease));
                }
            }
            Assert.Equal(BlockCount - 6, scheduler.MissingCount);
        }

        /// <summary>A refused block is not requested from the same peer again, and too many refusals drop the peer until it is found again.</summary>
        [Fact]
        public void RefusingPeersAreDropped()
        {
            var scheduler = Scheduler(8, 1);
            var peer = AddComplete(scheduler);
            var refused = new HashSet<int>();
            for (var failure = 0; failure < SwarmScheduler.MaxFailures; failure++)
            {
                Assert.Contains(peer, scheduler.Peers);
                var lease = scheduler.TryLease()!.Value;
                Assert.True(refused.Add(lease.Index), "A refused block must not be requested from the same peer again.");
                scheduler.Refuse(lease);
            }
            Assert.Empty(scheduler.Peers);
            Assert.Null(scheduler.TryLease());
            Assert.NotNull(scheduler.Add(peer.Peer));
        }

        /// <summary>A block the store lost is requested from others, however many were lost before.</summary>
        [Fact]
        public void LostLocalBlocksAreRequestedFromPeers()
        {
            var scheduler = Scheduler(1, 1);
            var self = Peer();
            scheduler.AddLocal(self, Bitfield.Full(BlockCount));
            for (var block = 0; block < BlockCount; block++)
            {
                var lease = scheduler.TryLease()!.Value;
                Assert.True(lease.Peer.IsLocal);
                scheduler.Refuse(lease);
            }
            Assert.Null(scheduler.TryLease());
            var peer = AddComplete(scheduler);
            Assert.Same(peer, scheduler.TryLease()!.Value.Peer);
        }

        /// <summary>A peer that sent false data stays out, and an answer from before does not bring its blocks back.</summary>
        [Fact]
        public void BannedPeersStayOut()
        {
            var scheduler = Scheduler(8, 2);
            var peer = AddComplete(scheduler);
            var lease = scheduler.TryLease()!.Value;
            scheduler.Return(lease);
            Assert.False(scheduler.IsMissing(peer.NodeId));
            scheduler.Drop(peer);
            Assert.True(scheduler.IsMissing(peer.NodeId));
            scheduler.Ban(peer);
            Assert.False(scheduler.IsMissing(peer.NodeId));
            scheduler.SetBlocks(peer, Bitfield.Full(BlockCount));
            Assert.Null(scheduler.Add(peer.Peer));
            Assert.Null(scheduler.Introduce(peer.Peer, IntroducerId));
            Assert.Null(scheduler.TryLease());
            Assert.Equal(BlockCount, scheduler.MissingCount);
        }

        /// <summary>Peers that merely contacted this node cannot take the room of the peers a lookup returns.</summary>
        [Fact]
        public void VisitorsLeaveRoomForFoundPeers()
        {
            var scheduler = Scheduler(8, 2);
            for (var visitor = 0; visitor < SwarmScheduler.MaxPeersWithVisitors; visitor++)
            {
                Assert.NotNull(scheduler.Add(Peer(), SwarmScheduler.MaxPeersWithVisitors));
            }
            Assert.Null(scheduler.Add(Peer(), SwarmScheduler.MaxPeersWithVisitors));
            for (var found = SwarmScheduler.MaxPeersWithVisitors; found < SwarmScheduler.MaxPeers; found++)
            {
                Assert.NotNull(scheduler.Add(Peer()));
            }
            Assert.Null(scheduler.Add(Peer()));
        }

        /// <summary>Introduced peers share the room of visitors, so lookups can still add as many as before.</summary>
        [Fact]
        public void IntroductionsLeaveRoomForFoundPeers()
        {
            var scheduler = Scheduler(8, 2);
            for (var index = 0; index < SwarmScheduler.MaxPeersWithVisitors; index++)
            {
                Assert.True(scheduler.Introduce(Peer(), IntroducerId)!.IsUnproven);
            }
            Assert.Null(scheduler.Introduce(Peer(), IntroducerId));
            Assert.Null(scheduler.Add(Peer(), SwarmScheduler.MaxPeersWithVisitors));
            Assert.False(scheduler.Add(Peer())!.IsUnproven);
        }

        /// <summary>Only a few introduced peers may claim endpoints in one globally routed network.</summary>
        [Fact]
        public void IntroductionsAreLimitedPerNetwork()
        {
            var scheduler = Scheduler(8, 2);
            var introduced = new List<SwarmPeer>();
            for (var host = 1; host <= SwarmScheduler.MaxIntroducedPerNetwork; host++)
            {
                introduced.Add(scheduler.Introduce(PeerAt("198.51.100." + host, "203.0.113." + host), IntroducerId)!);
            }
            Assert.Null(scheduler.Introduce(PeerAt("203.0.113.200"), IntroducerId));
            Assert.Null(scheduler.Introduce(PeerAt("192.0.2.1", "203.0.113.200"), IntroducerId));
            Assert.NotNull(scheduler.Introduce(PeerAt("192.0.2.1"), IntroducerId));
            Assert.NotNull(scheduler.Add(PeerAt("203.0.113.201")));
            scheduler.Drop(introduced[0]);
            Assert.NotNull(scheduler.Introduce(PeerAt("203.0.113.200"), IntroducerId));
        }

        /// <summary>An introduced peer that failed is not introduced again, but a lookup may still return it.</summary>
        [Fact]
        public void FailedIntroductionsAreNotRepeated()
        {
            var scheduler = Scheduler(8, 2);
            var peer = Peer();
            scheduler.Drop(scheduler.Introduce(peer, IntroducerId)!);
            Assert.False(scheduler.CanIntroduce(peer));
            Assert.Null(scheduler.Introduce(peer, IntroducerId));
            var found = scheduler.Add(peer);
            Assert.NotNull(found);
            scheduler.Drop(found!);
            for (var failure = 1; failure < SwarmScheduler.MaxFailedIntroductions; failure++)
            {
                scheduler.Drop(scheduler.Introduce(Peer(), IntroducerId)!);
            }
            Assert.Null(scheduler.Introduce(Peer(), IntroducerId));
            Assert.NotNull(scheduler.Add(Peer()));
        }

        /// <summary>A peer found by other means replaces its introduction, whose endpoints may be false, until that one answered.</summary>
        [Fact]
        public void FoundPeersReplaceUnprovenIntroductions()
        {
            var scheduler = Scheduler(8, 2);
            var peer = Peer();
            var introduced = scheduler.Introduce(peer, IntroducerId)!;
            var found = scheduler.Add(peer);
            Assert.NotNull(found);
            scheduler.SetBlocks(introduced, Bitfield.Full(BlockCount));
            scheduler.Drop(introduced);
            Assert.Null(scheduler.TryLease());
            scheduler.SetBlocks(found!, Bitfield.Full(BlockCount));
            Assert.Same(found, scheduler.TryLease()!.Value.Peer);
            var other = Peer();
            var proven = scheduler.Introduce(other, IntroducerId)!;
            scheduler.SetBlocks(proven, Bitfield.Full(BlockCount));
            Assert.Null(scheduler.Add(other));
            Assert.Contains(proven, scheduler.Peers);
        }

        /// <summary>An introduction is taken back only by everybody who made it, and the peer may be introduced again afterwards.</summary>
        [Fact]
        public void IntroductionsAreTakenBackByTheirIntroducers()
        {
            var scheduler = Scheduler(8, 2);
            var peer = Peer();
            var first = NodeHash();
            var second = NodeHash();
            scheduler.Retract(peer.NodeId, first);
            var introduced = scheduler.Introduce(peer, first);
            Assert.Null(scheduler.Introduce(peer, second));
            scheduler.Retract(peer.NodeId, NodeHash());
            scheduler.Retract(peer.NodeId, first);
            scheduler.Retract(peer.NodeId, first);
            Assert.Same(introduced, scheduler.Find(peer.NodeId));
            scheduler.Retract(peer.NodeId, second);
            Assert.Null(scheduler.Find(peer.NodeId));
            for (var round = 0; round <= SwarmScheduler.MaxFailedIntroductions; round++)
            {
                Assert.NotNull(scheduler.Introduce(peer, first));
                scheduler.Retract(peer.NodeId, first);
            }
        }

        /// <summary>Nobody can talk a download out of peers that it knows from elsewhere, that answered it or that it is asking.</summary>
        [Fact]
        public void OnlyIdleIntroductionsAreTakenBack()
        {
            var scheduler = Scheduler(8, 2);
            var found = scheduler.Add(Peer())!;
            scheduler.AddIntroducer(found.NodeId, IntroducerId);
            var proven = scheduler.Introduce(Peer(), IntroducerId)!;
            scheduler.SetBlocks(proven, Bitfield.Full(BlockCount));
            var asked = scheduler.Introduce(Peer(), IntroducerId)!;
            asked.IsBeingAsked = true;
            var replaced = scheduler.Introduce(Peer(), IntroducerId)!;
            var replacement = scheduler.Add(replaced.Peer)!;
            foreach (var peer in new[] { found, proven, asked, replacement })
            {
                scheduler.Retract(peer.NodeId, IntroducerId);
                Assert.Same(peer, scheduler.Find(peer.NodeId));
            }
        }

        /// <summary>Creates a scheduler for content of which every block is missing.</summary>
        /// <param name="limit">The most requests in flight.</param>
        /// <param name="perPeerLimit">The most requests in flight to one peer.</param>
        /// <returns>The scheduler, which reads <see cref="_lossRates"/>.</returns>
        private SwarmScheduler Scheduler(int limit, int perPeerLimit)
        {
            var options = new DHTNodeOptions { MaxConcurrentBlockRequests = limit, MaxBlockRequestsPerPeer = perPeerLimit };
            return new SwarmScheduler(new Bitfield(BlockCount), options, nodeId => _lossRates.GetValueOrDefault(nodeId));
        }

        /// <summary>Adds a peer that has every block.</summary>
        /// <param name="scheduler">The scheduler.</param>
        /// <returns>The added peer.</returns>
        private static SwarmPeer AddComplete(SwarmScheduler scheduler)
        {
            var peer = scheduler.Add(Peer());
            Assert.NotNull(peer);
            scheduler.SetBlocks(peer!, Bitfield.Full(BlockCount));
            return peer!;
        }

        /// <summary>Creates a peer with a new identity.</summary>
        /// <returns>The peer.</returns>
        private static DHTPeer Peer()
        {
            return PeerAt("127.0.0.1");
        }

        /// <summary>Creates a peer with a new identity at several addresses.</summary>
        /// <param name="addresses">The addresses.</param>
        /// <returns>The peer.</returns>
        private static DHTPeer PeerAt(params string[] addresses)
        {
            var endpoints = Array.ConvertAll(addresses, address => new DHTEndpoint(IPAddress.Parse(address), 1000, 0));
            return new DHTPeer(DHTContact.Create(new DHTIdentity()), endpoints);
        }
    }
}
