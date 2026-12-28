#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Verifies that nodes which accept packets but never answer cost lookups little time.</summary>
    [Trait("Category", "Network")]
    public sealed class SilentNodeTests
    {
        /// <summary>Finds the live neighbor long before the request timeout of the silent nodes in the routing table.</summary>
        /// <returns>Completion after the lookup.</returns>
        [Fact]
        public async Task LookupsDoNotWaitForSilentNodes()
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var silentPort = OpenSilentEndpoint(out var tcp, out var udp);
            using (udp)
            {
                var routing = new KademliaDHTRoutingTable();
                var options = new DHTNodeOptions { TcpPort = 0, UdpPort = 0 };
                await using var node = new MajDHTNode(options, routingTable: routing);
                await using var live = new MajDHTNode(new DHTNodeOptions { TcpPort = 0, UdpPort = 0 });
                await Task.WhenAll(node.StartAsync(timeout.Token), live.StartAsync(timeout.Token));
                await node.JoinAsync(live.LocalPeer, timeout.Token);
                var silent = new List<DHTPeer>();
                for (var index = 0; index < 5; index++)
                {
                    var peer = DHTPeer.Create(new DHTIdentity(), IPAddress.Loopback, silentPort.Tcp, silentPort.Udp, DHTCapabilities.Download);
                    silent.Add(peer);
                    routing.Observe(peer.Contact, peer.Endpoints[0]);
                }
                var clock = Stopwatch.StartNew();
                var found = await node.FindNodesAsync(NodeHash(), timeout.Token);
                clock.Stop();
                Assert.Contains(found, peer => peer.NodeId == live.NodeId);
                Assert.DoesNotContain(found, peer => silent.Exists(other => other.NodeId == peer.NodeId));
                Assert.True(clock.Elapsed < options.RequestTimeout - TimeSpan.FromSeconds(1),
                    "The lookup took " + clock.Elapsed + " although only the silence limit may delay it.");
            }
            tcp.Stop();
        }

        /// <summary>Reaches a node over the alternate transport within one request timeout when its preferred endpoint is silent.</summary>
        /// <returns>Completion after the lookups.</returns>
        [Fact]
        public async Task LookupsTryTheOtherTransportOfASilentNode()
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var silentPort = OpenSilentEndpoint(out var tcp, out var udp);
            using (udp)
            {
                var routing = new KademliaDHTRoutingTable();
                await using var node = new MajDHTNode(new DHTNodeOptions { TcpPort = 0, UdpPort = 0 }, routingTable: routing);
                await using var remote = new MajDHTNode(new DHTNodeOptions { TcpPort = null, UdpPort = 0 });
                await Task.WhenAll(node.StartAsync(timeout.Token), remote.StartAsync(timeout.Token));
                var remotePeer = new DHTPeer(remote.LocalContact,
                    new[] { new DHTEndpoint(IPAddress.Loopback, silentPort.Tcp, remote.LocalPeer.UdpPort()) });
                routing.Observe(remotePeer.Contact, remotePeer.Endpoints[0]);
                Assert.Equal(remote.NodeId, Assert.Single(await node.FindNodesAsync(NodeHash(), timeout.Token)).NodeId);
                // The silent transport was counted as lossy, so the next lookup starts with the one that works.
                var clock = Stopwatch.StartNew();
                Assert.Single(await node.FindNodesAsync(NodeHash(), timeout.Token));
                Assert.True(clock.Elapsed < TimeSpan.FromMilliseconds(900), "The second lookup still waited for the silent transport.");
            }
            tcp.Stop();
        }

        /// <summary>Opens a TCP listener and a UDP socket that never answer.</summary>
        /// <param name="tcp">The listener, whose backlog accepts connections without serving them.</param>
        /// <param name="udp">The socket.</param>
        /// <returns>The two ports.</returns>
        private static (int Tcp, int Udp) OpenSilentEndpoint(out TcpListener tcp, out UdpClient udp)
        {
            tcp = new TcpListener(IPAddress.Loopback, 0);
            tcp.Start(64);
            udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            return (((IPEndPoint)tcp.LocalEndpoint).Port, ((IPEndPoint)udp.Client.LocalEndPoint!).Port);
        }
    }
}
