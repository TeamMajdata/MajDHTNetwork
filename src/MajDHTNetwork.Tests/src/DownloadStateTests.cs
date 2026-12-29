#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks the state from which an interrupted download is resumed.</summary>
    public sealed class DownloadStateTests
    {
        /// <summary>The block size of the content.</summary>
        private const int BlockSize = 1024;

        /// <summary>
        /// Every selection of blocks survives a round trip: the restored tree proves exactly these blocks and can learn the
        /// others.
        /// </summary>
        /// <param name="count">The number of blocks, including single blocks and odd levels.</param>
        [Theory]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        [InlineData(5)]
        [InlineData(7)]
        public void EverySelectionOfBlocksSurvives(int count)
        {
            var content = Crypto.Random((count * BlockSize) - 10);
            var (manifest, complete) = Describe(content, BlockSize);
            for (var selection = 0; selection < 1 << count; selection++)
            {
                var written = new Bitfield(count);
                var tree = new MerkleTree(manifest);
                for (var index = 0; index < count; index++)
                {
                    if ((selection & (1 << index)) != 0)
                    {
                        written.Set(index, true);
                        tree.Add(manifest, index, Block(content, manifest, index), complete.Proof(index).Span);
                    }
                }
                var encoded = DownloadState.Encode(manifest, written, tree, Array.Empty<DHTEndpoint>());
                Assert.Equal(encoded, DownloadState.Encode(manifest, written, complete, Array.Empty<DHTEndpoint>()));
                var state = DownloadState.Parse(encoded, manifest.InfoHash);
                Assert.Equal(manifest.InfoHash, state.Manifest.InfoHash);
                Assert.Equal(written.Bytes.ToArray(), state.Written.Bytes.ToArray());
                for (var index = 0; index < count; index++)
                {
                    if (!written.Has(index))
                    {
                        state.Tree.Add(manifest, index, Block(content, manifest, index), complete.Proof(index).Span);
                    }
                    Assert.True(BytesEqual(complete.Proof(index), state.Tree.Proof(index)));
                    state.Tree.VerifyLocal(manifest, index, Block(content, manifest, index));
                }
            }
        }

        /// <summary>Any changed, missing or additional byte is noticed, and so is the state of other content.</summary>
        [Fact]
        public void DamagedStatesAreRejected()
        {
            var content = Crypto.Random(BlockSize * 6);
            var (manifest, tree) = Describe(content, BlockSize);
            var written = new Bitfield(6);
            written.Set(1, true);
            written.Set(4, true);
            var endpoints = new[] { new DHTEndpoint(IPAddress.Loopback, 1, 0), new DHTEndpoint(IPAddress.IPv6Loopback, 0, 2) };
            var encoded = DownloadState.Encode(manifest, written, tree, endpoints);
            Assert.Equal(2, DownloadState.Parse(encoded, manifest.InfoHash).Written.HeldCount);
            for (var position = 0; position < encoded.Length; position++)
            {
                var changed = (byte[])encoded.Clone();
                changed[position] ^= 0x10;
                Assert.ThrowsAny<InvalidDataException>(() => DownloadState.Parse(changed, manifest.InfoHash));
                Assert.ThrowsAny<InvalidDataException>(() => DownloadState.Parse(encoded.AsSpan(0, position).ToArray(), manifest.InfoHash));
            }
            var extended = new byte[encoded.Length + 1];
            encoded.CopyTo(extended, 0);
            Assert.ThrowsAny<InvalidDataException>(() => DownloadState.Parse(extended, manifest.InfoHash));
            Assert.ThrowsAny<InvalidDataException>(() => DownloadState.Parse(encoded, NodeHash()));
        }

        /// <summary>Keeps up to sixteen endpoints in their order, and rejects states with more of them or of an earlier version.</summary>
        [Fact]
        public void EndpointsSurviveInOrder()
        {
            var (manifest, tree) = Describe(Crypto.Random(BlockSize), BlockSize);
            var written = new Bitfield(1);
            var endpoints = new List<DHTEndpoint>();
            for (var port = 1; port <= AnsweredPeers.MaxEndpoints; port++)
            {
                // The longest addresses must fit as well.
                var address = IPAddress.Parse("fe80:1111:2222:3333:4444:5555:6666:7777%" + (uint.MaxValue - port));
                endpoints.Add(port % 2 == 0 ? new DHTEndpoint(address, 65535, 0) : new DHTEndpoint(IPAddress.Loopback, 0, port));
            }
            var encoded = DownloadState.Encode(manifest, written, tree, endpoints);
            Assert.Equal(endpoints, DownloadState.Parse(encoded, manifest.InfoHash).Endpoints);
            Assert.InRange(encoded.Length, 1, 2048);
            endpoints.Add(endpoints[0]);
            var excessive = DownloadState.Encode(manifest, written, tree, endpoints);
            Assert.ThrowsAny<InvalidDataException>(() => DownloadState.Parse(excessive, manifest.InfoHash));
            var earlier = Encoding.ASCII.GetBytes("MajDHT/1/download-state");
            earlier.CopyTo(encoded, encoded.AsSpan().IndexOf(ProtocolTags.DownloadState));
            Assert.ThrowsAny<InvalidDataException>(() => DownloadState.Parse(encoded, manifest.InfoHash));
        }

        /// <summary>Selects one block of the content.</summary>
        /// <param name="content">The complete content.</param>
        /// <param name="manifest">The manifest.</param>
        /// <param name="index">The block index.</param>
        /// <returns>The raw block.</returns>
        private static ReadOnlySpan<byte> Block(byte[] content, DHTManifest manifest, int index)
        {
            return content.AsSpan(index * manifest.BlockSize, manifest.BlockLength(index));
        }
    }
}
