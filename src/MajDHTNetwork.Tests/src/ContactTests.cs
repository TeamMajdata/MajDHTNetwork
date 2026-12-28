#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using MajDHTNetwork.Protocol;
using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks the signed contact rules for hints, the observed-endpoint encoding and Hello envelopes.</summary>
    public sealed class ContactTests
    {
        /// <summary>Round-trips a contact with hints, each naming a node and the endpoints the owner reached it at.</summary>
        [Fact]
        public void ContactsCarryHintsWithEndpoints()
        {
            var traversal = Traversal(1);
            var identity = new DHTIdentity();
            var contact = DHTContact.Create(identity, new[] { traversal });
            var parsed = new DHTContact(contact.Encoded.ToArray());
            var hint = Assert.Single(parsed.Hints);
            Assert.True(hint.IsSame(traversal), "A hint must carry the endpoints the owner reached the node at.");
            Assert.True(contact.SameAdvertisement(parsed), "Parsing must preserve the advertisement.");
            Assert.False(contact.SameAdvertisement(DHTContact.Create(identity)));
            Assert.True(DHTContact.Create(identity).Sequence > parsed.Sequence,
                "Each newly signed contact must supersede earlier contacts.");
        }

        /// <summary>Accepts at most three distinct hints other than the owner, and fits them at the longest addresses.</summary>
        [Fact]
        public void HintsMustNameAFewDistinctOtherNodes()
        {
            var identity = new DHTIdentity();
            Assert.Equal(3, DHTContact.Create(identity, new[] { Traversal(1), Traversal(2), Traversal(3) }).Hints.Count);
            var repeated = Traversal(1);
            Assert.ThrowsAny<InvalidDataException>(() => DHTContact.Create(identity, new[] { repeated, repeated }));
            Assert.ThrowsAny<InvalidDataException>(() => DHTContact.Create(identity,
                new[] { Traversal(1), Traversal(2), Traversal(3), Traversal(4) }));
            Assert.ThrowsAny<InvalidDataException>(() => DHTContact.Create(identity,
                new[] { new DHTTraversalNode(identity.NodeId, Traversal(1).Endpoints) }));
            Assert.ThrowsAny<InvalidDataException>(() => DHTContact.Create(identity, Array.Empty<DHTTraversalNode>(), TimeSpan.FromDays(3)));
            var longest = new List<DHTTraversalNode>();
            for (var index = 0; index < DHTContact.MaxHints; index++)
            {
                longest.Add(new DHTTraversalNode(TestSupport.NodeHash(), new[]
                {
                    new DHTEndpoint(IPAddress.Parse("2001:db8:1111:2222:3333:4444:5555:666" + index), 65535, 65535),
                    new DHTEndpoint(IPAddress.Parse("2001:db8:1111:2222:3333:4444:5555:777" + index), 65535, 65535)
                }));
            }
            Assert.Equal(DHTContact.MaxHints, DHTContact.Create(identity, longest).Hints.Count);
        }

        /// <summary>Rejects malformed Traversal node names and keeps the most recent endpoints of a peer.</summary>
        [Fact]
        public void TraversalNodeNamesAreValidated()
        {
            var endpoint = new DHTEndpoint(IPAddress.Parse("203.0.113.1"), 1000, 0);
            var other = new DHTEndpoint(IPAddress.Parse("203.0.113.2"), 1000, 0);
            Assert.ThrowsAny<ArgumentException>(() => new DHTTraversalNode("node", new[] { endpoint }));
            Assert.ThrowsAny<ArgumentException>(() => new DHTTraversalNode(TestSupport.NodeHash(), Array.Empty<DHTEndpoint>()));
            Assert.ThrowsAny<ArgumentException>(() => new DHTTraversalNode(TestSupport.NodeHash(), new[] { endpoint, endpoint }));
            var contact = DHTContact.Create(new DHTIdentity());
            Assert.Null(DHTTraversalNode.FromPeer(new DHTPeer(contact, Array.Empty<DHTEndpoint>())));
            var last = new DHTEndpoint(IPAddress.Parse("203.0.113.3"), 0, 2000);
            var named = DHTTraversalNode.FromPeer(new DHTPeer(contact, new[] { endpoint, other, last }));
            Assert.Equal(new[] { other, last }, named!.Endpoints);
            using var writer = new Wire();
            named.Write(writer);
            using var reader = new Wire(writer.WrittenMemory);
            Assert.True(DHTTraversalNode.Read(reader).IsSame(named));
            reader.End();
            using var empty = new Wire();
            empty.Put(Crypto.Random(32));
            empty.PutLong(0);
            using var emptyReader = new Wire(empty.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => DHTTraversalNode.Read(emptyReader));
        }

        /// <summary>Merges observations per address, keeps at most four addresses and encodes a peer canonically.</summary>
        [Fact]
        public void ObservedEndpointsMergeAndRoundTrip()
        {
            var address = IPAddress.Parse("198.51.100.7");
            var tcp = DHTEndpoint.Observed(DHTTransport.Tcp, new IPEndPoint(address, 4000));
            var udp = DHTEndpoint.Observed(DHTTransport.Udp, new IPEndPoint(address, 4001));
            var merged = tcp.Merge(udp);
            Assert.Equal(4000, merged.TcpPort);
            Assert.Equal(4001, merged.UdpPort);
            Assert.ThrowsAny<ArgumentException>(() => tcp.Merge(new DHTEndpoint(IPAddress.Parse("198.51.100.8"), 1, 0)));
            Assert.ThrowsAny<ArgumentException>(() => new DHTEndpoint(IPAddress.Any, 1, 0));
            Assert.ThrowsAny<ArgumentException>(() => new DHTEndpoint(IPAddress.Loopback, 0, 0));
            var contact = DHTContact.Create(new DHTIdentity());
            Assert.ThrowsAny<ArgumentException>(() => new DHTPeer(contact, new[] { tcp, udp }));
            var peer = new DHTPeer(contact, new[] { tcp }).WithEndpoint(udp);
            Assert.Equal(merged, Assert.Single(peer.Endpoints));
            for (var index = 1; index <= 4; index++)
            {
                peer = peer.WithEndpoint(new DHTEndpoint(IPAddress.Parse("203.0.113." + index), 1000, 0));
            }
            // The oldest address gives way once more than four addresses were observed.
            Assert.Equal(4, peer.Endpoints.Count);
            Assert.DoesNotContain(peer.Endpoints, endpoint => endpoint.Address.Equals(address));
            Assert.Equal(IPAddress.Parse("203.0.113.4"), peer.Endpoints[3].Address);
            Assert.True(peer.WasObservedAt(DHTTransport.Tcp, new IPEndPoint(IPAddress.Parse("203.0.113.4"), 1000)));
            Assert.False(peer.WasObservedAt(DHTTransport.Udp, new IPEndPoint(IPAddress.Parse("203.0.113.4"), 1000)));
            using var writer = new Wire();
            peer.Write(writer);
            using var reader = new Wire(writer.WrittenMemory);
            var read = DHTPeer.Read(reader);
            reader.End();
            Assert.Equal(peer.NodeId, read.NodeId);
            Assert.True(read.SameEndpoints(peer), "A peer must round trip with its observed endpoints in order.");
        }

        /// <summary>Authenticates a signed plaintext Hello request and rejects tampering.</summary>
        [Fact]
        public void HelloRequestsAreSigned()
        {
            var identity = new DHTIdentity();
            var receiver = new DHTIdentity();
            var sender = DHTPeer.Create(identity, IPAddress.Loopback, 22001, 0);
            var hello = new Packet(sender, Crypto.Random(16), (byte)Operation.Hello, ReadOnlyMemory<byte>.Empty).SealHello(identity);
            var opened = Packet.Open(receiver, hello);
            Assert.Equal(identity.NodeId, opened.Sender.NodeId);
            Assert.Equal((byte)Operation.Hello, opened.Kind);
            var tampered = (byte[])hello.Clone();
            tampered[tampered.Length - 1] ^= 1;
            Assert.ThrowsAny<CryptographicException>(() => Packet.Open(receiver, tampered));
            Assert.ThrowsAny<InvalidDataException>(() => new Packet(sender, Crypto.Random(16), (byte)Operation.Ping, ReadOnlyMemory<byte>.Empty)
                .SealHello(identity));
        }

        /// <summary>Validates dual-stack listener and bootstrap-endpoint options.</summary>
        [Fact]
        public void AddressOptionsAreValidatedPerAddressFamily()
        {
            var dual = new DHTNodeOptions { ListenAddresses = new List<IPAddress> { IPAddress.Any, IPAddress.IPv6Any } }.Snapshot();
            Assert.Equal(2, dual.ListenAddresses.Count);
            Assert.ThrowsAny<ArgumentException>(() => new DHTNodeOptions
            {
                ListenAddresses = new List<IPAddress> { IPAddress.Loopback, IPAddress.Any }
            }.Snapshot());
            Assert.ThrowsAny<ArgumentException>(() => new DHTNodeOptions { ListenAddresses = new List<IPAddress>() }.Snapshot());
            Assert.ThrowsAny<ArgumentException>(() => new DHTNodeOptions
            {
                BootstrapEndpoints = new List<IPEndPoint> { new IPEndPoint(IPAddress.Loopback, 0) }
            }.Snapshot());
        }

        /// <summary>Names a random Traversal node.</summary>
        /// <param name="host">The last address octet.</param>
        /// <returns>The named node.</returns>
        private static DHTTraversalNode Traversal(int host)
        {
            return new DHTTraversalNode(TestSupport.NodeHash(), new[] { new DHTEndpoint(IPAddress.Parse("203.0.113." + host), 42000, 42000) });
        }
    }
}
