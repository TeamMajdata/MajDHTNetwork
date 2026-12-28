#nullable enable

using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>Verifies packet value semantics and copies without transferring buffer ownership.</summary>
    [Collection(AllocationCollection.Name)]
    public sealed class ValueTypeTests
    {
        /// <summary>The runner-owned sink used only after allocation measurements finish.</summary>
        private readonly ITestOutputHelper _output;

        /// <summary>Creates a test instance with allocation diagnostics.</summary>
        /// <param name="output">The diagnostic sink supplied by xUnit.</param>
        public ValueTypeTests(ITestOutputHelper output)
        {
            _output = output;
        }

        /// <summary>Keeps default packet metadata readable while rejecting operations that require a sender.</summary>
        [Fact]
        public void DefaultPacketsRejectSenderDependentOperations()
        {
            var packet = default(Packet);
            var identity = new DHTIdentity();
            var recipient = CreatePeer(identity);

            Assert.True(packet.RequestId.IsEmpty);
            Assert.True(packet.Body.IsEmpty);
            Assert.Equal((byte)0, packet.Kind);
            Assert.Throws<InvalidOperationException>(() =>
            {
                _ = packet.Sender;
            });
            Assert.Throws<InvalidOperationException>(() => packet.Seal(identity, recipient));
        }

        /// <summary>Rejects a missing sender instead of constructing an invalid nondefault packet.</summary>
        [Fact]
        public void PacketConstructorRejectsMissingSenders()
        {
            var exception = Assert.Throws<ArgumentNullException>(() =>
                new Packet((DHTContact)null!, new byte[16], (byte)Operation.Ping, ReadOnlyMemory<byte>.Empty));

            Assert.Equal("sender", exception.ParamName);
        }

        /// <summary>Rejects correlation identifiers outside the protocol's 128-bit width.</summary>
        /// <param name="length">The invalid correlation identifier length.</param>
        [Theory]
        [InlineData(0)]
        [InlineData(15)]
        [InlineData(17)]
        public void PacketConstructorRequiresExactly16CorrelationBytes(int length)
        {
            var sender = CreatePeer(new DHTIdentity());

            var exception = Assert.Throws<ArgumentException>(() =>
                new Packet(sender, new byte[length], (byte)Operation.Ping, ReadOnlyMemory<byte>.Empty));

            Assert.Equal("requestId", exception.ParamName);
        }

        /// <summary>Preserves borrowed array slices, offsets and sender references when packet values are copied.</summary>
        [Fact]
        public void PacketCopiesBorrowConstructorMemoryWithoutCloning()
        {
            var sender = CreatePeer(new DHTIdentity());
            var requestBytes = new byte[24];
            var bodyBytes = new byte[] { 10, 11, 12, 13, 14, 15, 16, 17 };
            var original = new Packet(sender, requestBytes.AsMemory(4, 16), (byte)Operation.Find, bodyBytes.AsMemory(2, 3));
            var copy = original;
            original = default;

            Assert.Same(sender.Contact, copy.Sender);
            Assert.Equal((byte)Operation.Find, copy.Kind);
            Assert.True(MemoryMarshal.TryGetArray(copy.RequestId, out var requestView));
            Assert.Same(requestBytes, requestView.Array);
            Assert.Equal(4, requestView.Offset);
            Assert.Equal(16, requestView.Count);
            Assert.True(MemoryMarshal.TryGetArray(copy.Body, out var bodyView));
            Assert.Same(bodyBytes, bodyView.Array);
            Assert.Equal(2, bodyView.Offset);
            Assert.Equal(3, bodyView.Count);

            requestBytes[4] = 0x82;
            bodyBytes[2] = 0x56;

            Assert.Equal((byte)0x82, copy.RequestId.Span[0]);
            Assert.Equal((byte)0x56, copy.Body.Span[0]);
            Assert.True(original.Body.IsEmpty);
        }

        /// <summary>
        /// Shares an opened packet's plaintext across copies: the plaintext lives in the envelope buffer, which opening consumes,
        /// and never aliases the sender's request or body inputs.
        /// </summary>
        [Fact]
        public void DecodedPacketCopiesShareEnvelopePlaintextWithoutAliasingSenderBuffers()
        {
            var senderIdentity = new DHTIdentity();
            var recipientIdentity = new DHTIdentity();
            var sender = CreatePeer(senderIdentity);
            var recipient = CreatePeer(recipientIdentity);
            var requestBytes = new byte[20];
            var bodyBytes = new byte[] { 10, 11, 12, 13, 14, 15 };
            requestBytes.AsSpan(2, 16).Fill(0x31);
            var request = new Packet(sender, requestBytes.AsMemory(2, 16), (byte)Operation.Find, bodyBytes.AsMemory(1, 3));
            var encrypted = request.Seal(senderIdentity, recipient);
            var cipherText = (byte[])encrypted.Clone();
            var opened = Packet.Open(recipientIdentity, encrypted);
            var copy = opened;

            Assert.Equal(opened.RequestId, copy.RequestId);
            Assert.Equal(opened.Body, copy.Body);
            Assert.Same(opened.Sender, copy.Sender);
            Assert.True(MemoryMarshal.TryGetArray(copy.RequestId, out var requestView));
            Assert.NotSame(requestBytes, requestView.Array);
            Assert.Same(encrypted, requestView.Array);
            Assert.True(MemoryMarshal.TryGetArray(copy.Body, out var bodyView));
            Assert.NotSame(bodyBytes, bodyView.Array);
            Assert.Same(encrypted, bodyView.Array);
            Assert.False(encrypted.AsSpan().SequenceEqual(cipherText), "Opening must decrypt the envelope in place.");

            opened = default;
            Array.Clear(requestBytes, 0, requestBytes.Length);
            Array.Clear(bodyBytes, 0, bodyBytes.Length);

            Assert.True(opened.Body.IsEmpty);
            Assert.Equal(sender.NodeId, copy.Sender.NodeId);
            Assert.Equal((byte)Operation.Find, copy.Kind);
            Assert.Equal(new byte[] { 11, 12, 13 }, copy.Body.ToArray());
            Assert.Equal(new string('1', 16), Encoding.ASCII.GetString(copy.RequestId.Span));
            // A consumed envelope cannot be opened again; the failed authentication zeroes the plaintext it now holds.
            Assert.ThrowsAny<CryptographicException>(() => Packet.Open(recipientIdentity, encrypted));
            Assert.True(copy.Body.Span.SequenceEqual(new byte[3]), "A failed reopen must zero the consumed envelope.");
        }

        /// <summary>Uses the authenticated packet value when present and the fallback only when the nullable is absent.</summary>
        /// <param name="hasAuthenticatedPacket">Whether the optional response already contains a packet.</param>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void NullablePacketsPreserveCoalescingSemantics(bool hasAuthenticatedPacket)
        {
            var sender = CreatePeer(new DHTIdentity());
            var authenticated = new Packet(sender, new byte[16], (byte)Operation.Find, new byte[] { 3 });
            var fallback = new Packet(sender, new byte[16], (byte)Operation.Block, new byte[] { 7 });
            Packet? optional = hasAuthenticatedPacket ? authenticated : (Packet?)null;

            var selected = optional ?? fallback;
            var expected = hasAuthenticatedPacket ? authenticated : fallback;

            Assert.Same(sender.Contact, selected.Sender);
            Assert.Equal(expected.Kind, selected.Kind);
            Assert.Equal(expected.RequestId, selected.RequestId);
            Assert.Equal(expected.Body, selected.Body);
        }

        /// <summary>Requires packet construction and copying to reuse prepared references without allocating wrappers.</summary>
        [Fact]
        [Trait("Category", "Allocation")]
        public void PacketConstructionAndCopyingDoNotAllocate()
        {
            var sender = CreatePeer(new DHTIdentity());
            var requestId = new byte[16].AsMemory();
            var body = new byte[64].AsMemory();
            var packets = new Packet[256];
            for (var i = 0; i < packets.Length; i++)
            {
                packets[i] = new Packet(sender, requestId, (byte)Operation.Find, body);
            }

            var before = GC.GetAllocatedBytesForCurrentThread();
            for (var i = 0; i < 10000; i++)
            {
                var packet = new Packet(sender, requestId, (byte)Operation.Find, body);
                var copy = packet;
                packets[i % packets.Length] = copy;
            }
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            _output.WriteLine("Packet construction and copying: " + allocated + " bytes for 10000 iterations.");
            var retained = packets[9999 % packets.Length];
            Assert.Same(sender.Contact, retained.Sender);
            Assert.Equal((ReadOnlyMemory<byte>)requestId, retained.RequestId);
            Assert.Equal((ReadOnlyMemory<byte>)body, retained.Body);
            Assert.Equal(0L, allocated);
        }

        /// <summary>Creates a signed contact without opening network listeners.</summary>
        /// <param name="identity">The identity signing the contact.</param>
        /// <returns>A live loopback contact usable in packet tests.</returns>
        private static DHTPeer CreatePeer(DHTIdentity identity)
        {
            return DHTPeer.Create(identity, IPAddress.Loopback, 22000, 22001);
        }
    }
}
