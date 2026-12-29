#nullable enable

using System;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Verifies over real sockets that maintenance refreshes the routing distance buckets without recent lookups.</summary>
    [Trait("Category", "Network")]
    public sealed class BucketRefreshTests
    {
        /// <summary>Learns a distant node that the lookups of the own identifier never return.</summary>
        /// <returns>Completion once the distant node is routed.</returns>
        [Fact]
        public async Task RefreshesFindDistantNodes()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var identity = new DHTIdentity();
            // Every near node knows two other near nodes, so with a bucket size of two it never refers the distant one to a
            // lookup of the own identifier.
            var near = new List<(MajDHTNode Node, KademliaDHTRoutingTable Table)>();
            for (var index = 0; index < 3; index++)
            {
                near.Add(CreateNode(IdentityInHalf(identity, isSameHalf: true), TimeSpan.FromMinutes(5)));
            }
            var (distant, _) = CreateNode(IdentityInHalf(identity, isSameHalf: false), TimeSpan.FromMinutes(5));
            var (node, table) = CreateNode(identity, TimeSpan.FromSeconds(1));
            await using var firstOwner = near[0].Node;
            await using var secondOwner = near[1].Node;
            await using var thirdOwner = near[2].Node;
            await using var distantOwner = distant;
            await using var nodeOwner = node;
            await Task.WhenAll(near[0].Node.StartAsync(token), near[1].Node.StartAsync(token), near[2].Node.StartAsync(token), distant.StartAsync(token));
            foreach (var (_, known) in near)
            {
                foreach (var (other, _) in near)
                {
                    Learn(known, other.LocalPeer);
                }
                Learn(known, distant.LocalPeer);
            }
            Learn(table, near[0].Node.LocalPeer);
            await node.StartAsync(token);
            while (table.Closest(distant.NodeId, 1)[0].NodeId != distant.NodeId)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(20), token);
            }
        }

        /// <summary>Looks up one random target per due bucket and leaves the bucket alone afterwards.</summary>
        /// <returns>Completion after several maintenance passes.</returns>
        [Fact]
        public async Task EachBucketIsRefreshedOncePerInterval()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var gate = new object();
            var targets = new List<string>();
            await using var peer = new ScriptedPeer(IPAddress.Loopback);
            peer.Script((packet, source) =>
            {
                using var response = new Wire();
                if (packet.Kind == (byte)Operation.Find)
                {
                    using var request = new Wire(packet.Body);
                    lock (gate)
                    {
                        targets.Add(FindMessage.ReadRequest(request).Target);
                    }
                    FindMessage.WriteResponse(response, Array.Empty<DHTPeer>(), Array.Empty<DHTPeer>());
                }
                return (0, response.ToArray());
            });
            // The peer is the only one known and lies in the farthest bucket, which is therefore the only one to refresh.
            var identity = IdentityInHalf(peer.Identity, isSameHalf: false);
            var (node, table) = CreateNode(identity, TimeSpan.FromSeconds(1));
            await using var owner = node;
            Learn(table, peer.Peer);
            await node.StartAsync(token);
            var passes = 0;
            while (passes < 3)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(20), token);
                lock (gate)
                {
                    passes = targets.FindAll(target => target == identity.NodeId).Count;
                }
            }
            lock (gate)
            {
                var refreshed = Assert.Single(targets, target => target != identity.NodeId);
                Assert.Equal(255, XorDistance.Bucket(Convert.FromHexString(identity.NodeId), Convert.FromHexString(refreshed)));
            }
        }

        /// <summary>Creates a TCP node with a small bucket size and a routing table the test can fill.</summary>
        /// <param name="identity">The identity.</param>
        /// <param name="maintenance">The maintenance interval.</param>
        /// <returns>The unstarted node and its routing table.</returns>
        private static (MajDHTNode Node, KademliaDHTRoutingTable Table) CreateNode(DHTIdentity identity, TimeSpan maintenance)
        {
            var options = Options(DHTTransport.Tcp);
            options.BucketSize = 2;
            options.MaintenanceInterval = maintenance;
            var table = new KademliaDHTRoutingTable();
            return (new MajDHTNode(options, identity, routingTable: table), table);
        }

        /// <summary>Adds a peer to a routing table as if the node had exchanged a request with it.</summary>
        /// <param name="table">The routing table.</param>
        /// <param name="peer">The peer at its listening endpoint.</param>
        private static void Learn(KademliaDHTRoutingTable table, DHTPeer peer)
        {
            table.Observe(peer.Contact, peer.Endpoints[0]);
        }

        /// <summary>Creates an identity in the same or the other half of the identifier space as another one.</summary>
        /// <param name="other">The other identity.</param>
        /// <param name="isSameHalf">Whether the first bits of both identifiers are equal.</param>
        /// <returns>The identity.</returns>
        private static DHTIdentity IdentityInHalf(DHTIdentity other, bool isSameHalf)
        {
            while (true)
            {
                var identity = new DHTIdentity();
                var isInSameHalf = ((Convert.FromHexString(identity.NodeId)[0] ^ Convert.FromHexString(other.NodeId)[0]) & 0x80) == 0;
                if (isInSameHalf == isSameHalf)
                {
                    return identity;
                }
            }
        }
    }
}
