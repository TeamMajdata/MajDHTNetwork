#nullable enable

using System;
using System.Linq;
using System.Net;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks which endpoints a download keeps for resuming.</summary>
    public sealed class AnsweredPeersTests
    {
        /// <summary>Lists each peer once, at the endpoint of its latest answer, and the latest peer first.</summary>
        [Fact]
        public void TheLatestAnswerCounts()
        {
            var answered = new AnsweredPeers(Array.Empty<DHTEndpoint>());
            var first = NodeHash();
            answered.Record(first, Endpoint(1));
            answered.Record(NodeHash(), Endpoint(2));
            Assert.Equal(new[] { Endpoint(2), Endpoint(1) }, answered.Endpoints());
            answered.Record(first, Endpoint(3));
            Assert.Equal(new[] { Endpoint(3), Endpoint(2) }, answered.Endpoints());
            // Somebody else listens there now.
            answered.Record(NodeHash(), Endpoint(2));
            Assert.Equal(new[] { Endpoint(2), Endpoint(3) }, answered.Endpoints());
        }

        /// <summary>Keeps the endpoints of the earlier download until enough other peers answered.</summary>
        [Fact]
        public void EarlierEndpointsMakeRoomForNewAnswers()
        {
            var earlier = Enumerable.Range(1, AnsweredPeers.MaxEndpoints).Select(Endpoint).ToArray();
            var answered = new AnsweredPeers(earlier);
            Assert.Equal(earlier, answered.Endpoints());
            answered.Record(NodeHash(), Endpoint(3));
            Assert.Equal(new[] { Endpoint(3), Endpoint(1), Endpoint(2), Endpoint(4) }, answered.Endpoints().Take(4));
            Assert.Equal(AnsweredPeers.MaxEndpoints, answered.Endpoints().Count);
            answered.Record(NodeHash(), Endpoint(100));
            Assert.Equal(AnsweredPeers.MaxEndpoints, answered.Endpoints().Count);
            Assert.Equal(Endpoint(100), answered.Endpoints()[0]);
            Assert.DoesNotContain(Endpoint(AnsweredPeers.MaxEndpoints), answered.Endpoints());
        }

        /// <summary>Forgets a peer that sent false data, wherever it answered and even if only the earlier download met it.</summary>
        [Fact]
        public void BannedPeersAreForgotten()
        {
            var answered = new AnsweredPeers(new[] { Endpoint(1), Endpoint(2) });
            var banned = new DHTPeer(DHTContact.Create(new DHTIdentity()), new[] { Endpoint(1) });
            answered.Record(banned.NodeId, Endpoint(3));
            answered.Remove(banned);
            Assert.Equal(new[] { Endpoint(2) }, answered.Endpoints());
        }

        /// <summary>Creates a TCP endpoint.</summary>
        /// <param name="port">The port.</param>
        /// <returns>The endpoint.</returns>
        private static DHTEndpoint Endpoint(int port)
        {
            return new DHTEndpoint(IPAddress.Loopback, port, 0);
        }
    }
}
