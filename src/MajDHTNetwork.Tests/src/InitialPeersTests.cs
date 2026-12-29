#nullable enable

using System;
using System.Collections.Generic;
using System.Net;
using MajDHTNetwork.Node;
using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks when a download contacts the endpoints it was told to start with.</summary>
    public sealed class InitialPeersTests
    {
        /// <summary>The time between two contacts with one endpoint.</summary>
        private static readonly TimeSpan _interval = TimeSpan.FromSeconds(30);

        /// <summary>Contacts every endpoint at once, but no more of them than allowed at the same time.</summary>
        [Fact]
        public void EndpointsAreContactedInOrderWithinTheLimit()
        {
            var peers = Create(3);
            var schedule = new InitialPeers(peers, parallelism: 2);
            Assert.Equal(TimeSpan.Zero, schedule.NextDue(_interval, IsWanted));
            Assert.Equal(new[] { peers[0], peers[1] }, TakeDue(schedule, TimeSpan.Zero));
            Assert.Equal(TimeSpan.MaxValue, schedule.NextDue(_interval, IsWanted));
            Assert.Empty(TakeDue(schedule, TimeSpan.Zero));
            schedule.Record(peers[1], null, TimeSpan.FromSeconds(1));
            Assert.Equal(TimeSpan.Zero, schedule.NextDue(_interval, IsWanted));
            Assert.Equal(new[] { peers[2] }, TakeDue(schedule, TimeSpan.FromSeconds(1)));
        }

        /// <summary>Contacts an endpoint again some time after the last contact ended, and sooner if the interval gets shorter.</summary>
        [Fact]
        public void ContactsAreRepeated()
        {
            var peers = Create(1);
            var schedule = new InitialPeers(peers, parallelism: 2);
            TakeDue(schedule, TimeSpan.Zero);
            var ended = TimeSpan.FromSeconds(10);
            schedule.Record(peers[0], null, ended);
            Assert.Equal(ended + _interval, schedule.NextDue(_interval, IsWanted));
            Assert.Empty(TakeDue(schedule, ended + _interval - TimeSpan.FromTicks(1)));
            Assert.Equal(ended + TimeSpan.FromSeconds(2), schedule.NextDue(TimeSpan.FromSeconds(2), IsWanted));
            Assert.Equal(peers, TakeDue(schedule, ended + _interval));
        }

        /// <summary>Leaves an endpoint alone while the node that answered there last is not wanted, even if it was silent since.</summary>
        [Fact]
        public void UnwantedNodesAreNotContacted()
        {
            var peers = Create(1);
            var schedule = new InitialPeers(peers, parallelism: 2);
            TakeDue(schedule, TimeSpan.Zero);
            schedule.Record(peers[0], "node", TimeSpan.Zero);
            Assert.Equal(peers, TakeDue(schedule, _interval));
            schedule.Record(peers[0], null, _interval);
            var due = new List<InitialPeer>();
            schedule.TakeDue(_interval * 2, _interval, nodeId => nodeId != "node", due);
            Assert.Empty(due);
            Assert.Equal(TimeSpan.MaxValue, schedule.NextDue(_interval, nodeId => nodeId != "node"));
        }

        /// <summary>Puts off only first contacts.</summary>
        [Fact]
        public void FirstContactsCanBePutOff()
        {
            var peers = Create(2);
            var schedule = new InitialPeers(peers, parallelism: 1);
            TakeDue(schedule, TimeSpan.Zero);
            schedule.Record(peers[0], null, TimeSpan.FromSeconds(5));
            schedule.Postpone(TimeSpan.FromSeconds(1));
            Assert.Equal(TimeSpan.FromSeconds(1) + _interval, schedule.NextDue(_interval, IsWanted));
            Assert.Equal(new[] { peers[1] }, TakeDue(schedule, TimeSpan.FromSeconds(1) + _interval));
        }

        /// <summary>Selects the endpoints to contact when every node is wanted.</summary>
        /// <param name="schedule">The schedule.</param>
        /// <param name="now">The current time.</param>
        /// <returns>The endpoints.</returns>
        private static List<InitialPeer> TakeDue(InitialPeers schedule, TimeSpan now)
        {
            var due = new List<InitialPeer>();
            schedule.TakeDue(now, _interval, IsWanted, due);
            return due;
        }

        /// <summary>Wants every node.</summary>
        /// <param name="nodeId">The node identifier.</param>
        /// <returns>Always true.</returns>
        private static bool IsWanted(string nodeId)
        {
            return true;
        }

        /// <summary>Creates endpoints that were not contacted yet.</summary>
        /// <param name="count">The number of endpoints.</param>
        /// <returns>The endpoints.</returns>
        private static List<InitialPeer> Create(int count)
        {
            var peers = new List<InitialPeer>();
            for (var port = 1; port <= count; port++)
            {
                peers.Add(new InitialPeer(new IPEndPoint(IPAddress.Loopback, port), DHTTransport.Tcp));
            }
            return peers;
        }
    }
}
