#nullable enable

using System;
using System.IO;
using MajDHTNetwork.Protocol;
using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks the bitfield layout and its boundaries.</summary>
    public sealed class BitfieldTests
    {
        /// <summary>Fills bitfields of every trailing length bit by bit and round-trips them.</summary>
        /// <param name="count">The number of blocks.</param>
        [Theory]
        [InlineData(1)]
        [InlineData(7)]
        [InlineData(8)]
        [InlineData(9)]
        [InlineData(DHTManifest.MaxBlocks)]
        public void BitfieldsRoundTripAtByteBoundaries(int count)
        {
            var blocks = new Bitfield(count);
            Assert.Equal((count + 7) / 8, blocks.Bytes.Length);
            Assert.True(blocks.Set(count - 1, true), "The first change of a bit must be reported.");
            Assert.False(blocks.Set(count - 1, true), "Setting a set bit changes nothing.");
            Assert.True(blocks.Has(count - 1));
            Assert.Equal(1, Bitfield.Parse(blocks.Bytes, count).HeldCount);
            for (var index = 0; index < count; index++)
            {
                blocks.Set(index, true);
            }
            Assert.True(blocks.IsComplete);
            Assert.True(blocks.Bytes.SequenceEqual(Bitfield.Full(count).Bytes), "A filled bitfield must equal a full one.");
            Assert.True(Bitfield.Parse(blocks.Bytes, count).IsComplete);
            var copy = blocks.Clone();
            Assert.True(copy.Set(0, false));
            Assert.True(blocks.IsComplete && copy.HeldCount == count - 1, "A copy must be independent.");
        }

        /// <summary>Puts the first block into the highest bit of the first byte.</summary>
        [Fact]
        public void FirstBlockIsTheHighestBit()
        {
            var blocks = new Bitfield(10);
            blocks.Set(0, true);
            blocks.Set(9, true);
            Assert.Equal(new byte[] { 0x80, 0x40 }, blocks.Bytes.ToArray());
        }

        /// <summary>Rejects wrong lengths, set bits beyond the last block and indexes outside the content.</summary>
        [Fact]
        public void MalformedBitfieldsAreRejected()
        {
            Assert.ThrowsAny<InvalidDataException>(() => Bitfield.Parse(new byte[] { 0, 0 }, 8));
            Assert.ThrowsAny<InvalidDataException>(() => Bitfield.Parse(ReadOnlySpan<byte>.Empty, 1));
            Assert.ThrowsAny<InvalidDataException>(() => Bitfield.Parse(new byte[] { 0xff, 0x40 }, 9));
            Assert.Equal(9, Bitfield.Parse(new byte[] { 0xff, 0x80 }, 9).HeldCount);
            Assert.ThrowsAny<ArgumentOutOfRangeException>(() => new Bitfield(0));
            Assert.ThrowsAny<ArgumentOutOfRangeException>(() => new Bitfield(DHTManifest.MaxBlocks + 1));
            Assert.ThrowsAny<ArgumentOutOfRangeException>(() => new Bitfield(8).Has(8));
            Assert.ThrowsAny<ArgumentOutOfRangeException>(() => new Bitfield(8).Set(-1, true));
        }
    }
}
