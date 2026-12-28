#nullable enable

using System;
using System.IO;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks the canonical manifest encoding, which every infohash depends on, and its limits.</summary>
    public sealed class ManifestTests
    {
        /// <summary>Reproduces infohashes computed by an independent implementation.</summary>
        /// <param name="length">The content length; byte i of the content is i modulo 251.</param>
        /// <param name="blockSize">The block size.</param>
        /// <param name="blockCount">The expected block count.</param>
        /// <param name="infoHash">The expected infohash.</param>
        [Theory]
        [InlineData(0, 16384, 1, "7147d4625052e42948777d9ec9fb4652a5512da95fcbca1e284d71870ae72e1a")]
        [InlineData(2500, 1024, 3, "2dc0c1ca8f50171e9d37f30386ee882f884751b363a9342d1a046d4a9c2c7408")]
        public void InfoHashesMatchFixedVectors(int length, int blockSize, int blockCount, string infoHash)
        {
            var content = new byte[length];
            for (var index = 0; index < length; index++)
            {
                content[index] = (byte)(index % 251);
            }
            var manifest = Describe(content, blockSize).Manifest;
            Assert.Equal(infoHash, manifest.InfoHash);
            Assert.Equal(blockCount, manifest.BlockCount);
            var parsed = DHTManifest.Parse(manifest.ToBytes());
            Assert.Equal(infoHash, parsed.InfoHash);
            Assert.Equal(length, parsed.Length);
            Assert.Equal(blockSize, parsed.BlockSize);
            Assert.Equal(manifest.MerkleRoot, parsed.MerkleRoot);
        }

        /// <summary>Gives the last block the remaining length and rejects blocks outside the content.</summary>
        [Fact]
        public void BlockLengthsCoverTheContent()
        {
            var root = NodeHash();
            Assert.Equal(0, new DHTManifest(0, 1024, root).BlockLength(0));
            var manifest = new DHTManifest(2049, 1024, root);
            Assert.Equal(1024, manifest.BlockLength(1));
            Assert.Equal(1, manifest.BlockLength(2));
            Assert.Equal(1024, new DHTManifest(2048, 1024, root).BlockLength(1));
            Assert.ThrowsAny<ArgumentOutOfRangeException>(() => manifest.BlockLength(3));
            Assert.ThrowsAny<ArgumentOutOfRangeException>(() => manifest.BlockLength(-1));
        }

        /// <summary>Refuses content outside the length, block size and block count limits, also when it is decoded.</summary>
        [Fact]
        public void LimitsAreEnforced()
        {
            var root = NodeHash();
            Assert.Equal(DHTManifest.MaxBlocks, new DHTManifest(DHTManifest.MaxLength, 4096, root).BlockCount);
            Assert.ThrowsAny<ArgumentException>(() => new DHTManifest(DHTManifest.MaxLength, 4095, root));
            Assert.ThrowsAny<ArgumentException>(() => new DHTManifest(DHTManifest.MaxLength + 1, 32768, root));
            Assert.ThrowsAny<ArgumentException>(() => new DHTManifest(-1, 1024, root));
            Assert.ThrowsAny<ArgumentException>(() => new DHTManifest(1, 1023, root));
            Assert.ThrowsAny<ArgumentException>(() => new DHTManifest(1, 32769, root));
            Assert.ThrowsAny<ArgumentException>(() => new DHTManifest(1, 1024, "not a root"));
            foreach (var (length, blockSize) in new[] { (-1L, 1024L), (DHTManifest.MaxLength, 1024L), (1L, 0L), (1L, long.MaxValue), (long.MaxValue, 1024L) })
            {
                using var writer = new Wire();
                writer.Put(ProtocolTags.Manifest);
                writer.PutLong(length);
                writer.PutLong(blockSize);
                writer.PutDigest(root);
                Assert.ThrowsAny<InvalidDataException>(() => DHTManifest.Parse(writer.WrittenSpan));
            }
        }

        /// <summary>Accepts only the exact canonical encoding.</summary>
        [Fact]
        public void MalformedEncodingsAreRejected()
        {
            var encoded = Describe(new byte[] { 1, 2, 3 }, 1024).Manifest.ToBytes();
            Assert.ThrowsAny<InvalidDataException>(() => DHTManifest.Parse(encoded.AsSpan(0, encoded.Length - 1)));
            var trailing = new byte[encoded.Length + 1];
            encoded.CopyTo(trailing, 0);
            Assert.ThrowsAny<InvalidDataException>(() => DHTManifest.Parse(trailing));
            Assert.ThrowsAny<InvalidDataException>(() => DHTManifest.Parse(new byte[DHTManifest.MaxEncodedLength + 1]));
            var otherVersion = (byte[])encoded.Clone();
            otherVersion[15] ^= 1;
            Assert.ThrowsAny<InvalidDataException>(() => DHTManifest.Parse(otherVersion));
        }
    }
}
