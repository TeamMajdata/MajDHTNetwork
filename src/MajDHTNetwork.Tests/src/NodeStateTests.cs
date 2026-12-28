using System;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using Xunit;

#nullable enable

namespace MajDHTNetwork.Tests
{
    /// <summary>Exercises the bounds of the node's replay cache, quotas and punched-route table without starting a node.</summary>
    public sealed class NodeStateTests
    {
        /// <summary>Shares one entry between identical requests, separates senders and rejects a reused identifier.</summary>
        [Fact]
        public void ReplayCacheCoalescesIdenticalRequestsAndRejectsConflicts()
        {
            var cache = new ReplayCache(CreateContext(new DHTNodeOptions()));
            var sender = CreateContact();
            var requestId = new byte[16];

            var first = cache.ClaimReply(CreateRequest(sender, requestId, 1), out var isFirstOwner);
            var repeated = cache.ClaimReply(CreateRequest(sender, requestId, 1), out var isRepeatedOwner);
            var other = cache.ClaimReply(CreateRequest(CreateContact(), requestId, 1), out var isOtherOwner);

            Assert.True(isFirstOwner);
            Assert.False(isRepeatedOwner);
            Assert.Same(first, repeated);
            Assert.True(isOtherOwner);
            Assert.NotSame(first, other);
            Assert.Throws<InvalidDataException>(() => cache.ClaimReply(CreateRequest(sender, requestId, 2), out _));
        }

        /// <summary>Refuses new requests while every entry is pending and replaces a completed entry afterwards.</summary>
        [Fact]
        public void FullReplayCacheOnlyReplacesCompletedReplies()
        {
            var cache = new ReplayCache(CreateContext(new DHTNodeOptions { MaxConcurrentRequests = 1 }));
            var sender = CreateContact();
            var completed = cache.ClaimReply(CreateRequest(sender, new byte[16], 0), out _);
            for (var index = 1; index < 4; index++)
            {
                cache.ClaimReply(CreateRequest(sender, CreateRequestId(index), 0), out _);
            }

            Assert.Throws<IOException>(() => cache.ClaimReply(CreateRequest(sender, CreateRequestId(4), 0), out _));

            completed.Completion.SetResult(ReadOnlyMemory<byte>.Empty);
            cache.ClaimReply(CreateRequest(sender, CreateRequestId(4), 0), out var isAdmitted);
            cache.ClaimReply(CreateRequest(sender, CreateRequestId(1), 0), out var isPendingReplaced);

            Assert.True(isAdmitted);
            Assert.False(isPendingReplaced);
        }

        /// <summary>Limits the uses of each key and the number of keys within one window.</summary>
        [Fact]
        public void QuotaLimitsUsesPerKeyAndTrackedKeys()
        {
            var context = CreateContext(new DHTNodeOptions { MaxNatRegistrations = 2 });
            var quota = new ProbeQuota(context, TimeSpan.FromHours(1));
            lock (context.Gate)
            {
                Assert.True(quota.TakeProbeQuotaLocked("first", 2));
                Assert.True(quota.TakeProbeQuotaLocked("first", 2));
                Assert.False(quota.TakeProbeQuotaLocked("first", 2));
                Assert.True(quota.TakeProbeQuotaLocked("second", 2));
                Assert.False(quota.TakeProbeQuotaLocked("third", 2));
            }
        }

        /// <summary>Returns the slots of a key and the key itself once its uses left the window.</summary>
        /// <returns>Completion after the window elapsed.</returns>
        [Fact]
        public async Task QuotaRecoversAfterItsWindow()
        {
            var window = TimeSpan.FromMilliseconds(50);
            var context = CreateContext(new DHTNodeOptions { MaxNatRegistrations = 1 });
            var quota = new ProbeQuota(context, window);
            lock (context.Gate)
            {
                Assert.True(quota.TakeProbeQuotaLocked("first", 1));
            }

            await Task.Delay(window * 4, TestContext.Current.CancellationToken);

            lock (context.Gate)
            {
                Assert.True(quota.TakeProbeQuotaLocked("second", 1));
            }
        }

        /// <summary>Evicts the route that expires first when the table is full, not the route that was added first.</summary>
        [Fact]
        public void FullRouteTableEvictsTheEarliestExpiry()
        {
            var context = CreateContext(new DHTNodeOptions { MaxNatRegistrations = 2 });
            var routes = new DirectRouteTable(context);
            var lasting = CreateContact();
            var expiring = CreateContact(TimeSpan.FromMinutes(1));
            var added = CreateContact();
            var endpoint = new IPEndPoint(IPAddress.Loopback, 9);
            lock (context.Gate)
            {
                routes.RememberDirectRouteLocked(lasting, DHTTransport.Udp, endpoint);
                routes.RememberDirectRouteLocked(expiring, DHTTransport.Udp, endpoint);
                routes.RememberDirectRouteLocked(added, DHTTransport.Udp, endpoint);
            }

            Assert.True(routes.HasDirectRoute(lasting.NodeId, DHTTransport.Udp));
            Assert.False(routes.HasDirectRoute(expiring.NodeId, DHTTransport.Udp));
            Assert.True(routes.HasDirectRoute(added.NodeId, DHTTransport.Udp));
            Assert.False(routes.HasDirectRoute(added.NodeId, DHTTransport.Tcp));
        }

        /// <summary>Keeps a route that replaced the one a failed exchange or keepalive refers to.</summary>
        [Fact]
        public void RouteTableKeepsReplacementsOfFailedRoutes()
        {
            var context = CreateContext(new DHTNodeOptions());
            var routes = new DirectRouteTable(context);
            var peer = CreateContact();
            var key = (peer.NodeId, DHTTransport.Udp);
            var failedEndpoint = new IPEndPoint(IPAddress.Loopback, 9);
            lock (context.Gate)
            {
                routes.RememberDirectRouteLocked(peer, DHTTransport.Udp, failedEndpoint);
                var failed = routes.FindLiveLocked(peer.NodeId, DHTTransport.Udp)!;
                routes.RememberDirectRouteLocked(peer, DHTTransport.Udp, new IPEndPoint(IPAddress.Loopback, 10));
                var replacement = routes.FindLiveLocked(peer.NodeId, DHTTransport.Udp)!;

                Assert.False(routes.RemoveLocked(key, failed));
                routes.RemoveFailedLocked(peer.NodeId, DHTTransport.Udp, failedEndpoint);
                Assert.Same(replacement, routes.FindLiveLocked(peer.NodeId, DHTTransport.Udp));
                Assert.True(routes.RemoveLocked(key, replacement));
                Assert.Null(routes.FindLiveLocked(peer.NodeId, DHTTransport.Udp));
            }
        }

        /// <summary>
        /// Skips the check right after an answered keepalive, however early or late the two checks run, but pings an idle route
        /// again one check later and retries an unanswered keepalive at the next check.
        /// </summary>
        /// <param name="jitterMilliseconds">The deviation of the second check from its period.</param>
        [Theory]
        [InlineData(-500)]
        [InlineData(0)]
        [InlineData(500)]
        public void DirectRoutesArePingedAtEverySecondCheckWhileIdle(int jitterMilliseconds)
        {
            var context = CreateContext(new DHTNodeOptions());
            var routes = new DirectRouteTable(context);
            var peer = CreateContact();
            var period = TimeSpan.FromSeconds(5);
            lock (context.Gate)
            {
                routes.RememberDirectRouteLocked(peer, DHTTransport.Udp, new IPEndPoint(IPAddress.Loopback, 9));
            }
            var pinged = DateTimeOffset.UtcNow + period;
            var route = Assert.Single(routes.ClaimIdleDirectRoutes(pinged, period)).Route;
            Assert.Empty(routes.ClaimIdleDirectRoutes(pinged + period, period));

            route.KeepAliveInFlight = false;
            route.LastKeepAlive = pinged;
            Assert.Empty(routes.ClaimIdleDirectRoutes(pinged + period + TimeSpan.FromMilliseconds(jitterMilliseconds), period));
            Assert.Single(routes.ClaimIdleDirectRoutes(pinged + period + period, period));

            route.KeepAliveInFlight = false;
            Assert.Single(routes.ClaimIdleDirectRoutes(pinged + period + period + period, period));
        }

        /// <summary>Creates the shared state of an unstarted node.</summary>
        /// <param name="options">The options holding the limits under test.</param>
        /// <returns>The shared state.</returns>
        private static NodeContext CreateContext(DHTNodeOptions options)
        {
            return new NodeContext(options, new DHTIdentity());
        }

        /// <summary>Creates a signed contact with a new identity.</summary>
        /// <param name="lifetime">The contact lease, or null for one hour.</param>
        /// <returns>The contact.</returns>
        private static DHTContact CreateContact(TimeSpan? lifetime = null)
        {
            return DHTContact.Create(new DHTIdentity(), DHTCapabilities.Provide, DHTReachability.Public, false, Array.Empty<DHTPeer>(),
                lifetime ?? TimeSpan.FromHours(1));
        }

        /// <summary>Creates a request whose body is one byte.</summary>
        /// <param name="sender">The sender.</param>
        /// <param name="requestId">The 16-byte correlation identifier.</param>
        /// <param name="content">The body byte.</param>
        /// <returns>The request.</returns>
        private static Packet CreateRequest(DHTContact sender, byte[] requestId, byte content)
        {
            return new Packet(sender, requestId, (byte)Operation.Ping, new[] { content });
        }

        /// <summary>Creates a distinct correlation identifier.</summary>
        /// <param name="value">The value of its first byte.</param>
        /// <returns>The 16-byte identifier.</returns>
        private static byte[] CreateRequestId(int value)
        {
            var requestId = new byte[16];
            requestId[0] = (byte)value;
            return requestId;
        }
    }
}
