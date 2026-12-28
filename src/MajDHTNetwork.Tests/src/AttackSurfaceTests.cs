#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>
    /// Adversarial regressions for the Hello, hint, statistics and concurrent-download surfaces,
    /// using real loopback sockets and scripted malicious peers.
    /// </summary>
    [Trait("Category", "Security")]
    public sealed class AttackSurfaceTests
    {
        /// <summary>Rejects plaintext Hello envelopes that name a recipient.</summary>
        [Fact]
        public void HelloEnvelopesCannotNameARecipient()
        {
            var sender = new DHTIdentity();
            var receiver = new DHTIdentity();
            var named = NamedHello(sender, DHTPeer.Create(sender, IPAddress.Loopback, 1000, 0), receiver.NodeId);
            Assert.ThrowsAny<CryptographicException>(() => Packet.Open(receiver, named));
        }

        /// <summary>
        /// A contact whose hint pairs one node's identifier with the endpoint of another cannot make this node register with or
        /// ask the node that answers there.
        /// </summary>
        /// <returns>Completion after the request failed without any traversal request.</returns>
        [Fact]
        public async Task HintsNamingAnotherNodesEndpointAreRejected()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            await using var client = new MajDHTNode(NodeOptions("127.0.0.1"));
            await client.StartAsync(token);
            await using var victim = new ScriptedPeer(IPAddress.Loopback);
            var forger = new DHTIdentity();
            var hint = new DHTTraversalNode(NodeHash(), victim.Peer.Endpoints);
            var forged = new DHTPeer(DHTContact.Create(forger, new[] { hint }), Array.Empty<DHTEndpoint>());
            await Assert.ThrowsAnyAsync<IOException>(() => client.ReadBlockAsync(ForgedRecord(forger), forged, 0, cancellationToken: token));
            Assert.Equal(1, victim.Received(Operation.Hello));
            Assert.Equal(0, victim.Received(Operation.Traversal));
        }

        /// <summary>
        /// A forged contact that names a genuine Traversal node as its hint cannot make that node introduce an
        /// unknown destination, and the request fails promptly.
        /// </summary>
        /// <returns>Completion after the bounded failure.</returns>
        [Fact]
        public async Task CopiedHintsCannotRedirectTrafficToUnknownNodes()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            await using var traversal = new MajDHTNode(NodeOptions("127.0.0.1"));
            await using var client = new MajDHTNode(NodeOptions("127.0.0.2"));
            await Task.WhenAll(traversal.StartAsync(token), client.StartAsync(token));
            await client.JoinAsync(traversal.LocalPeer, token);
            var forger = new DHTIdentity();
            var forged = new DHTPeer(DHTContact.Create(forger, new[] { DHTTraversalNode.FromPeer(traversal.LocalPeer)! }),
                Array.Empty<DHTEndpoint>());
            var started = DateTimeOffset.UtcNow;
            await Assert.ThrowsAnyAsync<IOException>(() => client.ReadBlockAsync(ForgedRecord(forger), forged, 0, cancellationToken: token));
            Assert.True(DateTimeOffset.UtcNow - started < TimeSpan.FromSeconds(10), "The failed introduction must not stall the request.");
        }

        /// <summary>A concurrent download fails over from a provider that went offline and records its losses.</summary>
        /// <returns>Completion after the verified download.</returns>
        [Fact]
        public async Task ConcurrentDownloadsFailOverFromAnOfflineProvider()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var token = deadline.Token;
            var providerOptions = Options(DHTTransport.Tcp);
            providerOptions.BlockSize = 1024;
            await using var first = new MajDHTNode(providerOptions);
            await using var second = new MajDHTNode(providerOptions);
            await using var client = new MajDHTNode(Options(DHTTransport.Tcp));
            await Task.WhenAll(first.StartAsync(token), second.StartAsync(token), client.StartAsync(token));
            var content = Crypto.Random(12 * 1024);
            using var source = new MemoryStream(content);
            var record = await first.PublishAsync("failover/file", source, cancellationToken: token);
            await second.JoinAsync(first.LocalPeer, token);
            using (var copy = new MemoryStream())
            {
                await second.DownloadAsync(record, copy, record.FileHash, token);
            }
            await client.JoinAsync(first.LocalPeer, token);
            var providers = await client.FindProvidersAsync(record.FileHash, token);
            Assert.Equal(2, providers.Count);
            await second.StopAsync();
            using var destination = new MemoryStream();
            await client.DownloadAsync(record, destination, record.FileHash, token);
            Assert.True(BytesEqual(content, destination.ToArray()), "The remaining provider must deliver the verified file.");
            var offline = client.GetPeerStatistics(second.NodeId);
            Assert.NotNull(offline);
            Assert.True(offline!.LostPackets > 0, "Failed transmissions to the offline provider must be recorded.");
        }

        /// <summary>Rejects peers and Traversal node names with too many endpoints.</summary>
        [Fact]
        public void MalformedContactsAndEndpointListsAreRejected()
        {
            var identity = new DHTIdentity();
            var endpoints = new List<DHTEndpoint>();
            for (var index = 0; index < 5; index++)
            {
                endpoints.Add(new DHTEndpoint(IPAddress.Parse("198.51.100." + (index + 1)), 1000, 0));
            }
            Assert.ThrowsAny<ArgumentException>(() => new DHTPeer(DHTContact.Create(identity), endpoints));
            Assert.ThrowsAny<ArgumentException>(() => new DHTTraversalNode(NodeHash(), endpoints));
        }

        /// <summary>Creates a valid record for content that nobody serves.</summary>
        /// <param name="publisher">The signing identity.</param>
        /// <returns>The record.</returns>
        private static DHTRecord ForgedRecord(DHTIdentity publisher)
        {
            var content = new byte[] { 1, 2, 3 };
            return DHTRecord.Create(publisher, "forged", Crypto.Hex(Crypto.Hash(content)), Crypto.Hex(MerkleTree.Leaf(content)),
                content.Length, 1024, 1, DateTimeOffset.UtcNow.AddHours(1));
        }

        /// <summary>Creates fast single-transport TCP options bound to one loopback host.</summary>
        /// <param name="address">The loopback address that models a distinct host.</param>
        /// <returns>Independent node options.</returns>
        private static DHTNodeOptions NodeOptions(string address)
        {
            var listen = IPAddress.Parse(address);
            return new DHTNodeOptions
            {
                ListenAddresses = new List<IPAddress> { listen },
                UdpPort = null,
                RequestTimeout = TimeSpan.FromMilliseconds(700),
                NatTraversalTimeout = TimeSpan.FromSeconds(2),
                NatPollInterval = TimeSpan.FromMilliseconds(75),
                NatRegistrationLifetime = TimeSpan.FromSeconds(3)
            };
        }

        /// <summary>Builds a signed plaintext Hello envelope that illegally names its recipient.</summary>
        /// <param name="identity">The sender identity.</param>
        /// <param name="sender">The sender.</param>
        /// <param name="recipient">The named recipient identifier.</param>
        /// <returns>The envelope bytes.</returns>
        private static byte[] NamedHello(DHTIdentity identity, DHTPeer sender, string recipient)
        {
            using var header = new Wire();
            header.PutText("MajDHT/2/envelope");
            header.PutByte((byte)Operation.Hello);
            header.PutText(recipient);
            header.Put(new byte[32]);
            header.Put(Crypto.Random(12));
            using var message = new Wire();
            message.Put(sender.Contact.Encoded);
            message.Put(Crypto.Random(16));
            message.PutLong(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            message.Put(ReadOnlySpan<byte>.Empty);
            using var signed = new Wire();
            signed.Put(header.WrittenSpan);
            signed.Put(message.WrittenSpan);
            using var payload = new Wire();
            payload.Put(message.WrittenSpan);
            payload.Put(identity.Sign(signed.WrittenMemory));
            using var outer = new Wire();
            outer.Put(header.WrittenSpan);
            outer.Put(payload.WrittenSpan);
            return outer.ToArray();
        }
    }
}
