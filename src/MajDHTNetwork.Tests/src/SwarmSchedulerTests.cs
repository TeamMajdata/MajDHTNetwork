#nullable enable

using System.Collections.Generic;
using System.Net;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks which peers a download requests blocks from.</summary>
    public sealed class SwarmSchedulerTests
    {
        /// <summary>The number of blocks of the downloaded content.</summary>
        private const int BlockCount = 16;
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
            scheduler.Ban(peer);
            scheduler.SetBlocks(peer, Bitfield.Full(BlockCount));
            Assert.Null(scheduler.Add(peer.Peer));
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
            return DHTPeer.Create(new DHTIdentity(), IPAddress.Loopback, 1000, 0);
        }
    }
}
