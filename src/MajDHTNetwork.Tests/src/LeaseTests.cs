#nullable enable

using System;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Exercises contact renewal and the limits on published and announced content.</summary>
    public sealed class LeaseTests
    {
        /// <summary>Renews the signed contact during maintenance, keeps serving content meanwhile and enforces the file limit.</summary>
        /// <returns>Completion after the regression assertions and node cleanup.</returns>
        [Fact]
        public async Task MaintenanceRenewsContactsAndKeepsContent()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var options = new DHTNodeOptions { UdpPort = null, MaxFileSize = 1024, MaintenanceInterval = TimeSpan.FromSeconds(1) };
            await using var node = new MajDHTNode(options);
            await node.StartAsync(token);
            var oldContact = node.LocalPeer;
            using var source = new MemoryStream(new byte[32]);
            var manifest = await node.PublishAsync(source, token);
            using var oversized = new MemoryStream(new byte[1025]);
            await Assert.ThrowsAnyAsync<ArgumentException>(() => node.PublishAsync(oversized, token));
            await Task.Delay(TimeSpan.FromSeconds(2.2), token);
            Assert.True(node.LocalPeer.ExpiresAt > oldContact.ExpiresAt, "Maintenance must refresh the signed contact lease.");
            Assert.NotNull(await node.GetManifestAsync(manifest.InfoHash, token));
            Assert.Equal(32, (await node.ReadBlockAsync(manifest, node.LocalPeer, 0, token)).Length);
        }

        /// <summary>Refuses announcements of further infohashes over the wire once the swarm index is full.</summary>
        /// <returns>Completion after the regression assertions and node cleanup.</returns>
        [Fact]
        public async Task AnnouncementsAreRefusedWhenTheSwarmIndexIsFull()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var options = Options(DHTTransport.Tcp);
            options.MaxSwarms = 1;
            await using var node = new MajDHTNode(options);
            await node.StartAsync(token);
            await using var announcer = new ScriptedPeer(IPAddress.Loopback);
            var known = NodeHash();
            Assert.Equal(0, (await AnnounceAsync(announcer, node, known, token)).Status);
            Assert.Equal(0, (await AnnounceAsync(announcer, node, known, token)).Status);
            Assert.Equal(1, (await AnnounceAsync(announcer, node, NodeHash(), token)).Status);
            Assert.Equal(announcer.Peer.NodeId, Assert.Single(await node.FindPeersAsync(known, token)).NodeId);
            Assert.Equal(1, (await announcer.SendAsync(node.LocalPeer, Operation.Announce, new byte[39], token)).Status);
        }

        /// <summary>Sends an Announce request.</summary>
        /// <param name="announcer">The announcing peer.</param>
        /// <param name="node">The node to announce to.</param>
        /// <param name="infoHash">The announced infohash.</param>
        /// <param name="token">The exchange deadline.</param>
        /// <returns>The response status and result.</returns>
        private static Task<(byte Status, ReadOnlyMemory<byte> Result)> AnnounceAsync(ScriptedPeer announcer, MajDHTNode node, string infoHash,
            CancellationToken token)
        {
            using var body = new Wire();
            AnnounceMessage.WriteRequest(body, infoHash);
            return announcer.SendAsync(node.LocalPeer, Operation.Announce, body.ToArray(), token);
        }
    }
}
