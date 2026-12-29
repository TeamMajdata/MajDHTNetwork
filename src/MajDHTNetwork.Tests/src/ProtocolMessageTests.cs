#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Exercises the public operation codecs that a custom node implementation builds on.</summary>
    public sealed class ProtocolMessageTests
    {
        /// <summary>Wraps a status byte and result and reads them back, rejecting rejections and malformed framing.</summary>
        [Fact]
        public void ResponseStatusFramesResultsAndRejections()
        {
            using var success = new Wire();
            ResponseStatus.WriteSuccess(success, new byte[] { 1, 2, 3 });
            Assert.True(BytesEqual(ResponseStatus.ReadResult(success.WrittenMemory), new byte[] { 1, 2, 3 }), "A successful result must round trip.");
            using var rejection = new Wire();
            ResponseStatus.WriteRejection(rejection);
            Assert.ThrowsAny<IOException>(() => ResponseStatus.ReadResult(rejection.WrittenMemory));
            using var trailing = new Wire();
            ResponseStatus.WriteSuccess(trailing, ReadOnlySpan<byte>.Empty);
            trailing.PutByte(0);
            Assert.ThrowsAny<InvalidDataException>(() => ResponseStatus.ReadResult(trailing.WrittenMemory));
        }

        /// <summary>Bounds peer lists by count and byte budget and verifies every contact and endpoint list when reading.</summary>
        [Fact]
        public void PeerListsRespectCountAndBudget()
        {
            var peers = new List<DHTPeer>();
            for (var index = 0; index < 3; index++)
            {
                peers.Add(DHTPeer.Create(new DHTIdentity(), IPAddress.Loopback, 1000 + index, 0));
            }
            using var full = new Wire();
            PeerList.Write(full, peers);
            using var fullReader = new Wire(full.WrittenMemory);
            var read = PeerList.Read(fullReader);
            fullReader.End();
            Assert.Equal(3, read.Count);
            Assert.Equal(peers[2].NodeId, read[2].NodeId);
            Assert.True(read[2].SameEndpoints(peers[2]), "The observed endpoints must round trip with their contact.");
            using var budgeted = new Wire();
            PeerList.Write(budgeted, peers, 8 + peers[0].Contact.Encoded.Length + PeerList.MaxEndpointsLength);
            using var budgetedReader = new Wire(budgeted.WrittenMemory);
            Assert.Single(PeerList.Read(budgetedReader));
            using var oversized = new Wire();
            oversized.PutLong(PeerList.MaxPeers + 1);
            using var oversizedReader = new Wire(oversized.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => PeerList.Read(oversizedReader));
            using var forged = new Wire();
            forged.PutLong(1);
            var bytes = peers[0].Contact.Encoded.ToArray();
            bytes[bytes.Length - 1] ^= 1;
            forged.Put(bytes);
            forged.PutLong(0);
            using var forgedReader = new Wire(forged.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => PeerList.Read(forgedReader));
            using var repeated = new Wire();
            repeated.PutLong(1);
            repeated.Put(peers[0].Contact.Encoded);
            repeated.PutLong(2);
            peers[0].Endpoints[0].Write(repeated);
            peers[0].Endpoints[0].Write(repeated);
            using var repeatedReader = new Wire(repeated.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => PeerList.Read(repeatedReader));
        }

        /// <summary>Round-trips both Find modes and result lists and rejects unknown modes and malformed targets.</summary>
        [Fact]
        public void FindMessagesRoundTrip()
        {
            foreach (var mode in new[] { FindMode.Nodes, FindMode.Peers })
            {
                var target = NodeHash();
                using var request = new Wire();
                FindMessage.WriteRequest(request, mode, target);
                using var reader = new Wire(request.WrittenMemory);
                var decoded = FindMessage.ReadRequest(reader);
                Assert.Equal(mode, decoded.Mode);
                Assert.Equal(target, decoded.Target);
            }
            using var unknown = new Wire();
            unknown.PutByte(2);
            unknown.PutDigest(NodeHash());
            using var unknownReader = new Wire(unknown.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => FindMessage.ReadRequest(unknownReader));
            using var text = new Wire();
            text.PutByte((byte)FindMode.Nodes);
            text.PutText(NodeHash());
            using var textReader = new Wire(text.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => FindMessage.ReadRequest(textReader));
            var node = DHTPeer.Create(new DHTIdentity(), IPAddress.Loopback, 2000, 0);
            var peer = DHTPeer.Create(new DHTIdentity(), IPAddress.Loopback, 2001, 0);
            using var response = new Wire();
            FindMessage.WriteResponse(response, new[] { node }, new[] { peer });
            using var responseReader = new Wire(response.WrittenMemory);
            var result = FindMessage.ReadResponse(responseReader);
            Assert.Equal(node.NodeId, Assert.Single(result.Nodes).NodeId);
            Assert.True(Assert.Single(result.Peers).SameEndpoints(peer), "Peers must round trip with their observed endpoints.");
        }

        /// <summary>Round-trips Announce and Have requests and authenticates a Have result against the requested infohash.</summary>
        [Fact]
        public void AnnounceAndHaveMessagesRoundTrip()
        {
            var manifest = Describe(Crypto.Random(2500), 1024).Manifest;
            using var announce = new Wire();
            AnnounceMessage.WriteRequest(announce, manifest.InfoHash);
            using var announceReader = new Wire(announce.WrittenMemory);
            Assert.Equal(manifest.InfoHash, AnnounceMessage.ReadRequest(announceReader));
            using var have = new Wire();
            HaveMessage.WriteRequest(have, HaveMode.Blocks, manifest.InfoHash);
            have.PutByte(0);
            using var trailing = new Wire(have.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => HaveMessage.ReadRequest(trailing));
            var blocks = new Bitfield(manifest.BlockCount);
            blocks.Set(1, true);
            using var response = new Wire();
            var peer = DHTPeer.Create(new DHTIdentity(), IPAddress.Loopback, 2001, 0);
            HaveMessage.WriteResponse(response, manifest, blocks, new SwarmChanges(new[] { peer }, Array.Empty<string>()));
            using var reader = new Wire(response.WrittenMemory);
            var result = HaveMessage.ReadResponse(reader, manifest.InfoHash);
            Assert.Equal(manifest.InfoHash, result.Manifest.InfoHash);
            Assert.True(result.Blocks.HeldCount == 1 && result.Blocks.Has(1), "The bitfield must round trip.");
            Assert.Equal(peer.NodeId, Assert.Single(result.Changes.Present).NodeId);
            Assert.True(result.Changes.Present[0].SameEndpoints(peer), "Peers must round trip with their observed endpoints.");
            using var otherReader = new Wire(response.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => HaveMessage.ReadResponse(otherReader, NodeHash()));
            using var mismatched = new Wire();
            HaveMessage.WriteResponse(mismatched, manifest, new Bitfield(9), SwarmChanges.None);
            using var mismatchedReader = new Wire(mismatched.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => HaveMessage.ReadResponse(mismatchedReader, manifest.InfoHash));
        }

        /// <summary>Writes the leading departed peers of a Have result and rejects results with invalid ones.</summary>
        [Fact]
        public void HaveResultsListDepartedPeers()
        {
            var manifest = Describe(Crypto.Random(2500), 1024).Manifest;
            var blocks = new Bitfield(manifest.BlockCount);
            var departed = new List<string>();
            while (departed.Count <= HaveMessage.MaxDeparted)
            {
                departed.Add(NodeHash());
            }
            foreach (var count in new[] { 0, 1, HaveMessage.MaxDeparted, HaveMessage.MaxDeparted + 1 })
            {
                using var response = new Wire();
                HaveMessage.WriteResponse(response, manifest, blocks, new SwarmChanges(Array.Empty<DHTPeer>(), departed.GetRange(0, count)));
                using var reader = new Wire(response.WrittenMemory);
                var result = HaveMessage.ReadResponse(reader, manifest.InfoHash);
                Assert.Empty(result.Changes.Present);
                Assert.Equal(departed.GetRange(0, Math.Min(count, HaveMessage.MaxDeparted)), result.Changes.Departed);
                using var shortened = new Wire(response.WrittenMemory.Slice(0, response.WrittenMemory.Length - 1));
                Assert.ThrowsAny<InvalidDataException>(() => HaveMessage.ReadResponse(shortened, manifest.InfoHash));
            }
            foreach (var count in new[] { -1, HaveMessage.MaxDeparted + 1 })
            {
                using var invalid = new Wire();
                invalid.Put(manifest.Encoded);
                invalid.Put(blocks.Bytes);
                PeerList.Write(invalid, Array.Empty<DHTPeer>(), HaveMessage.PeersBudget);
                invalid.PutLong(count);
                for (var index = 0; index < count; index++)
                {
                    invalid.PutDigest(departed[index]);
                }
                using var reader = new Wire(invalid.WrittenMemory);
                Assert.ThrowsAny<InvalidDataException>(() => HaveMessage.ReadResponse(reader, manifest.InfoHash));
            }
        }

        /// <summary>Round-trips Leave requests and rejects empty, oversized and incomplete ones.</summary>
        [Fact]
        public void LeaveRequestsNameSeveralInfohashes()
        {
            var infoHashes = new List<string>();
            while (infoHashes.Count < LeaveMessage.MaxInfoHashes)
            {
                infoHashes.Add(NodeHash());
            }
            foreach (var count in new[] { 1, infoHashes.Count })
            {
                using var request = new Wire();
                LeaveMessage.WriteRequest(request, infoHashes.GetRange(0, count));
                using var reader = new Wire(request.WrittenMemory);
                Assert.Equal(infoHashes.GetRange(0, count), LeaveMessage.ReadRequest(reader));
                using var shortened = new Wire(request.WrittenMemory.Slice(0, request.WrittenMemory.Length - 1));
                Assert.ThrowsAny<InvalidDataException>(() => LeaveMessage.ReadRequest(shortened));
                request.PutByte(0);
                using var trailing = new Wire(request.WrittenMemory);
                Assert.ThrowsAny<InvalidDataException>(() => LeaveMessage.ReadRequest(trailing));
            }
            using var body = new Wire();
            Assert.ThrowsAny<ArgumentException>(() => LeaveMessage.WriteRequest(body, Array.Empty<string>()));
            infoHashes.Add(NodeHash());
            Assert.ThrowsAny<ArgumentException>(() => LeaveMessage.WriteRequest(body, infoHashes));
            foreach (var count in new[] { -1, 0, LeaveMessage.MaxInfoHashes + 1 })
            {
                using var invalid = new Wire();
                invalid.PutLong(count);
                for (var index = 0; index < count; index++)
                {
                    invalid.PutDigest(infoHashes[index]);
                }
                using var reader = new Wire(invalid.WrittenMemory);
                Assert.ThrowsAny<InvalidDataException>(() => LeaveMessage.ReadRequest(reader));
            }
        }

        /// <summary>Round-trips both Have modes and rejects unknown ones.</summary>
        [Fact]
        public void HaveRequestsCarryTheirMode()
        {
            var infoHash = NodeHash();
            foreach (var mode in new[] { HaveMode.Blocks, HaveMode.BlocksAndPeers })
            {
                using var request = new Wire();
                HaveMessage.WriteRequest(request, mode, infoHash);
                using var reader = new Wire(request.WrittenMemory);
                var decoded = HaveMessage.ReadRequest(reader);
                Assert.Equal(mode, decoded.Mode);
                Assert.Equal(infoHash, decoded.InfoHash);
            }
            using var unknown = new Wire();
            unknown.PutByte(2);
            unknown.PutDigest(infoHash);
            using var unknownReader = new Wire(unknown.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => HaveMessage.ReadRequest(unknownReader));
        }

        /// <summary>Fits the largest bitfield and a full list of the largest peers into one sealed envelope.</summary>
        [Fact]
        public void TheLargestHaveResultFitsAnEnvelope()
        {
            var manifest = new DHTManifest(DHTManifest.MaxBlocks * 1024L, 1024, NodeHash());
            var hints = new DHTTraversalNode[DHTContact.MaxHints];
            for (var index = 0; index < hints.Length; index++)
            {
                hints[index] = new DHTTraversalNode(NodeHash(), new[]
                {
                    new DHTEndpoint(IPAddress.Parse("2001:db8:1111:2222:3333:4444:5555:666" + index), 65535, 65535),
                    new DHTEndpoint(IPAddress.Parse("2001:db8:1111:2222:3333:4444:5555:777" + index), 65535, 65535)
                });
            }
            var peers = new List<DHTPeer>();
            while (peers.Count < PeerList.MaxPeers)
            {
                var endpoints = new DHTEndpoint[DHTPeer.MaxEndpoints];
                for (var index = 0; index < endpoints.Length; index++)
                {
                    endpoints[index] = new DHTEndpoint(IPAddress.Parse("2001:db8:1111:2222:3333:4444:5555:777" + index), 65535, 65535);
                }
                peers.Add(new DHTPeer(DHTContact.Create(new DHTIdentity(), hints), endpoints));
            }
            var departed = new string[HaveMessage.MaxDeparted];
            Array.Fill(departed, NodeHash());
            using var result = new Wire();
            HaveMessage.WriteResponse(result, manifest, Bitfield.Full(manifest.BlockCount), new SwarmChanges(peers, departed));
            using var body = new Wire();
            ResponseStatus.WriteSuccess(body, result.WrittenSpan);
            var identity = new DHTIdentity();
            var packet = new Packet(DHTContact.Create(identity, hints), Crypto.Random(16), (byte)((byte)Operation.Have | 128), body.WrittenMemory);
            Assert.InRange(packet.Seal(identity, peers[0].Contact).Length, 1, Wire.MaxPacket);
            using var reader = new Wire(result.WrittenMemory);
            var decoded = HaveMessage.ReadResponse(reader, manifest.InfoHash);
            Assert.True(decoded.Blocks.IsComplete);
            Assert.Equal(PeerList.MaxPeers, decoded.Changes.Present.Count);
            Assert.Equal(departed, decoded.Changes.Departed);
            var perPeer = 8 + peers[0].Contact.Encoded.Length + PeerList.MaxEndpointsLength;
            Assert.InRange(PeerList.MaxPeers * perPeer, 1, HaveMessage.PeersBudget);
            // A peer of the largest size the protocol permits must not break the envelope either.
            using var departedLength = new Wire();
            departedLength.PutLong(departed.Length);
            Array.ForEach(departed, nodeId => departedLength.PutDigest(nodeId));
            var permitted = manifest.Encoded.Length + ((DHTManifest.MaxBlocks + 7) / 8) + HaveMessage.PeersBudget + departedLength.WrittenMemory.Length;
            Assert.InRange(permitted + (2 * DHTContact.MaxEncodedLength), 1, Wire.MaxPacket);
        }

        /// <summary>Round-trips Block requests and authenticates Block results against the requester's manifest.</summary>
        [Fact]
        public void BlockMessagesAuthenticateContent()
        {
            var content = Crypto.Random(2500);
            var (manifest, tree) = Describe(content, 1024);
            using var request = new Wire();
            BlockMessage.WriteRequest(request, manifest.InfoHash, 2);
            using var requestReader = new Wire(request.WrittenMemory);
            var decoded = BlockMessage.ReadRequest(requestReader);
            Assert.True(decoded.Index == 2 && decoded.InfoHash == manifest.InfoHash, "A block request must round trip.");
            using var outOfRange = new Wire();
            BlockMessage.WriteRequest(outOfRange, manifest.InfoHash, DHTManifest.MaxBlocks);
            using var outOfRangeReader = new Wire(outOfRange.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => BlockMessage.ReadRequest(outOfRangeReader));
            Assert.ThrowsAny<ArgumentOutOfRangeException>(() => new BlockRequest(manifest.InfoHash, -1));
            var last = content.AsSpan(2048).ToArray();
            using var response = new Wire();
            BlockMessage.WriteResponse(response, last, tree, 2);
            using var responseReader = new Wire(response.WrittenMemory);
            Assert.True(BytesEqual(BlockMessage.ReadResponse(responseReader, manifest, 2).Block, last), "A verified block must round trip.");
            using var wrongIndex = new Wire(response.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => BlockMessage.ReadResponse(wrongIndex, manifest, 1));
            var changed = (byte[])last.Clone();
            changed[0] ^= 1;
            using var tampered = new Wire();
            BlockMessage.WriteResponse(tampered, changed, tree, 2);
            using var tamperedReader = new Wire(tampered.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => BlockMessage.ReadResponse(tamperedReader, manifest, 2));
        }

        /// <summary>Round-trips observed endpoints and Punch tickets, rejecting wildcard addresses and wrong lengths.</summary>
        [Fact]
        public void ObservedEndpointsAndPunchTicketsRoundTrip()
        {
            var observed = new IPEndPoint(IPAddress.Parse("203.0.113.9"), 4242);
            using var endpoint = new Wire();
            ObservedEndpoint.Write(endpoint, observed);
            using var endpointReader = new Wire(endpoint.WrittenMemory);
            Assert.Equal(observed, ObservedEndpoint.Read(endpointReader));
            using var wildcard = new Wire();
            ObservedEndpoint.Write(wildcard, new IPEndPoint(IPAddress.Any, 1));
            using var wildcardReader = new Wire(wildcard.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => ObservedEndpoint.Read(wildcardReader));
            var ticket = Crypto.Random(PunchMessage.TicketLength);
            using var punch = new Wire();
            PunchMessage.WriteRequest(punch, ticket);
            Assert.True(BytesEqual(PunchMessage.ReadRequest(punch.WrittenMemory), ticket), "A punch ticket is sent raw.");
            Assert.ThrowsAny<InvalidDataException>(() => PunchMessage.ReadRequest(new byte[15]));
            Assert.ThrowsAny<ArgumentException>(() => PunchMessage.WriteRequest(punch, new byte[17]));
        }

        /// <summary>Round-trips every Traversal action and result and enforces the action and ticket rules.</summary>
        [Fact]
        public void TraversalMessagesRoundTrip()
        {
            var identity = new DHTIdentity();
            var peer = DHTPeer.Create(identity, IPAddress.Loopback, 5000, 5000);
            var observed = new IPEndPoint(IPAddress.Parse("198.51.100.7"), 6000);
            var expiry = DateTimeOffset.FromUnixTimeMilliseconds(DateTimeOffset.UtcNow.AddSeconds(5).ToUnixTimeMilliseconds());
            using var register = new Wire();
            TraversalMessage.WriteRegisterRequest(register);
            using var registerReader = new Wire(register.WrittenMemory);
            Assert.Equal(TraversalAction.Register, TraversalMessage.ReadAction(registerReader));
            TraversalMessage.ReadRegisterRequest(registerReader);
            using var introduce = new Wire();
            TraversalMessage.WriteIntroduceRequest(introduce, peer.NodeId);
            using var introduceReader = new Wire(introduce.WrittenMemory);
            Assert.Equal(TraversalAction.Introduce, TraversalMessage.ReadAction(introduceReader));
            Assert.Equal(peer.NodeId, TraversalMessage.ReadIntroduceRequest(introduceReader));
            using var badTarget = new Wire();
            TraversalMessage.WriteIntroduceRequest(badTarget, "not-a-node-id");
            using var badTargetReader = new Wire(badTarget.WrittenMemory);
            TraversalMessage.ReadAction(badTargetReader);
            Assert.ThrowsAny<InvalidDataException>(() => TraversalMessage.ReadIntroduceRequest(badTargetReader));
            using var unknown = new Wire();
            unknown.PutByte(2);
            using var unknownReader = new Wire(unknown.WrittenMemory);
            Assert.ThrowsAny<InvalidDataException>(() => TraversalMessage.ReadAction(unknownReader));
            var ticket = Crypto.Random(TraversalMessage.TicketLength);
            var introduction = new TraversalIntroduction(peer.Contact, observed, ticket, expiry);
            using var poll = new Wire();
            TraversalMessage.WritePollResponse(poll, introduction);
            using var pollReader = new Wire(poll.WrittenMemory);
            var polled = TraversalMessage.ReadPollResponse(pollReader);
            Assert.True(polled.HasValue, "A poll with an introduction must round trip.");
            var hasSameParty = polled!.Value.Peer.NodeId == peer.NodeId && polled.Value.Endpoint.Equals(observed);
            var hasSameLease = BytesEqual(polled.Value.Ticket, ticket) && polled.Value.ExpiresAt == expiry;
            Assert.True(hasSameParty && hasSameLease, "The introduction must round trip.");
            using var idle = new Wire();
            TraversalMessage.WritePollResponse(idle, null);
            using var idleReader = new Wire(idle.WrittenMemory);
            Assert.False(TraversalMessage.ReadPollResponse(idleReader).HasValue, "An idle poll carries no introduction.");
            using var introduced = new Wire();
            TraversalMessage.WriteIntroduction(introduced, introduction);
            using var introducedReader = new Wire(introduced.WrittenMemory);
            Assert.Equal(peer.NodeId, TraversalMessage.ReadIntroduceResponse(introducedReader).Peer.NodeId);
            Assert.ThrowsAny<ArgumentException>(() => new TraversalIntroduction(peer.Contact, observed, new byte[8], expiry));
        }
    }
}
