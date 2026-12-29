#nullable enable

using System;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Exercises real TCP-only and UDP-only discovery and verified transfers.</summary>
    public sealed class NetworkTests
    {
        /// <summary>Discovers the genuine provider through a node that only introduced it and preserves exact multi-block content.</summary>
        /// <param name="transport">The only transport enabled on all three nodes.</param>
        /// <returns>Completion after the regression assertions and node cleanup.</returns>
        [Theory]
        [InlineData(DHTTransport.Tcp)]
        [InlineData(DHTTransport.Udp)]
        public async Task IndirectDiscoveryDownloadsVerifiedContent(DHTTransport transport)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(90));
            var token = deadline.Token;
            await using var network = await ThreeNodeNetwork.CreateAsync(transport, token);
            var downloader = network.Downloader;
            var infoHash = network.Manifest.InfoHash;
            Assert.True(downloader.KnownPeers.Count >= 2, "A bootstrap must introduce other nodes.");
            var found = await downloader.GetManifestAsync(infoHash, token);
            Assert.Equal(infoHash, found?.InfoHash);
            var peers = await downloader.FindPeersAsync(infoHash, token);
            Assert.True(peers.Count == 1 && peers[0].NodeId == network.Provider.NodeId, "The bootstrap node must not claim content it does not hold.");
            using var destination = new MemoryStream();
            await downloader.DownloadAsync(infoHash, destination, token);
            Assert.True(BytesEqual(network.Input, destination.ToArray()), "Multi-block network download must match exact file bytes.");
            Assert.True((await downloader.FindNodesAsync(NodeHash(), token)).Count >= 1, "XOR lookup must return reachable contacts.");
        }

        /// <summary>Fails without writing anything when no node provides the requested infohash.</summary>
        /// <returns>Completion after the failed download.</returns>
        [Fact]
        public async Task UnknownContentFailsWithoutWriting()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            await using var network = await ThreeNodeNetwork.CreateAsync(DHTTransport.Tcp, token);
            var unknown = NodeHash();
            Assert.Null(await network.Downloader.GetManifestAsync(unknown, token));
            using var destination = new MemoryStream();
            await Assert.ThrowsAnyAsync<IOException>(() => network.Downloader.DownloadAsync(unknown, destination, token));
            Assert.Equal(0, destination.Length);
            await Assert.ThrowsAnyAsync<ArgumentException>(() => network.Downloader.DownloadAsync("not-a-hash", destination, token));
        }

        /// <summary>Rejects authenticated corrupt content and recovers by retrying a healthy provider.</summary>
        /// <returns>Completion after the regression assertions and node cleanup.</returns>
        [Fact]
        public async Task CorruptProvidersAreRejectedAndHealthyProvidersAreRetried()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(90));
            var token = deadline.Token;
            var honestStore = new GatedStore();
            await using var honest = new MajDHTNode(Options(DHTTransport.Tcp), contentStore: honestStore);
            await using var client = new MajDHTNode(Options(DHTTransport.Tcp));
            await Task.WhenAll(honest.StartAsync(token), client.StartAsync(token));
            await client.JoinAsync(honest.LocalPeer, token);
            var input = Crypto.Random(40000);
            using var source = new MemoryStream(input);
            var manifest = await honest.PublishAsync(source, cancellationToken: token);
            var identity = new DHTIdentity();
            DHTPeer? maliciousPeer = null;
            var corruptBlocks = 0;
            var handler = new Func<ReadOnlyMemory<byte>, CancellationToken, Task<ReadOnlyMemory<byte>>>((encoded, cancellation) =>
            {
                var packet = Packet.Open(identity, encoded);
                using var operation = new Wire();
                if (packet.Kind == (byte)Operation.Find)
                {
                    FindMessage.WriteResponse(operation, Array.Empty<DHTPeer>(), Array.Empty<DHTPeer>());
                }
                else if (packet.Kind == (byte)Operation.Have)
                {
                    HaveMessage.WriteResponse(operation, manifest, Bitfield.Full(manifest.BlockCount), Array.Empty<DHTPeer>());
                }
                else if (packet.Kind == (byte)Operation.Block)
                {
                    if (Interlocked.Increment(ref corruptBlocks) >= 2)
                    {
                        // The honest provider waits until the download has received a corrupt block.
                        honestStore.Release();
                    }
                    using var request = new Wire(packet.Body);
                    var index = BlockMessage.ReadRequest(request).Index;
                    operation.Put(new byte[manifest.BlockLength(index)]);
                    operation.Put(ReadOnlySpan<byte>.Empty);
                }
                using var body = new Wire();
                body.PutByte(0);
                body.Put(operation.ToArray());
                return Task.FromResult<ReadOnlyMemory<byte>>(new Packet(maliciousPeer!, packet.RequestId, (byte)(packet.Kind | 128), body.ToArray()).Seal(identity, packet.Sender));
            });
            await using var malicious = new SocketTransport(Options(DHTTransport.Tcp).Snapshot(), handler, NullLogger.Instance);
            malicious.Bind();
            maliciousPeer = DHTPeer.Create(identity, IPAddress.Loopback, malicious.TcpPort, 0);
            malicious.Run();
            await Assert.ThrowsAnyAsync<InvalidDataException>(() => client.ReadBlockAsync(manifest, maliciousPeer, 0, cancellationToken: token));
            using var announcement = new Wire();
            AnnounceMessage.WriteRequest(announcement, manifest.InfoHash);
            var announce = new Packet(maliciousPeer, Crypto.Random(16), (byte)Operation.Announce, announcement.ToArray()).Seal(identity, honest.LocalPeer);
            await malicious.ExchangeAsync(honest.LocalPeer, announce, token);
            Assert.True((await client.FindPeersAsync(manifest.InfoHash, token)).Count == 2, "Provider lookup must support independent seeders for one hash.");
            var tree = Describe(input, manifest.BlockSize).Tree;
            for (var index = 0; index < tree.Count; index++)
            {
                honestStore.Hold(tree.LeafId(index));
            }
            using var destination = new MemoryStream();
            await client.DownloadAsync(manifest.InfoHash, destination, token);
            Assert.True(BytesEqual(input, destination.ToArray()) && corruptBlocks >= 2, "Download must reject corrupt blocks and retry the healthy provider.");
        }
    }
}
