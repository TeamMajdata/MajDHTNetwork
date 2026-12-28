#nullable enable

using System.Collections.Generic;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks the order in which a download requests blocks.</summary>
    public sealed class BlockPickerTests
    {
        /// <summary>The block that the fewest peers have is requested first.</summary>
        [Fact]
        public void RareBlocksAreRequestedFirst()
        {
            var picker = new BlockPicker(new Bitfield(4));
            var all = Bitfield.Full(4);
            picker.Recount(null, all);
            picker.Recount(null, Blocks(4, 0, 1, 2));
            picker.Recount(null, Blocks(4, 0, 1));
            Assert.Equal(3, picker.Pick("a", all));
            Assert.Equal(2, picker.Pick("a", all));
            var common = new HashSet<int?> { picker.Pick("a", all), picker.Pick("a", all) };
            Assert.True(common.SetEquals(new int?[] { 0, 1 }));
            Assert.Null(picker.Pick("a", all));
        }

        /// <summary>A peer that leaves or gains blocks changes which block is rare.</summary>
        [Fact]
        public void RarityFollowsThePeers()
        {
            var picker = new BlockPicker(new Bitfield(2));
            var all = Bitfield.Full(2);
            picker.Recount(null, all);
            var other = Blocks(2, 0);
            picker.Recount(null, other);
            var changed = Blocks(2, 1);
            picker.Recount(other, changed);
            Assert.Equal(0, picker.Pick("a", all));
            picker.Release(0, "a");
            picker.Recount(changed, null);
            picker.Recount(null, other);
            Assert.Equal(1, picker.Pick("a", all));
        }

        /// <summary>Downloads that start at the same time do not all request the same block first.</summary>
        [Fact]
        public void EquallyRareBlocksAreRequestedInRandomOrder()
        {
            var first = new HashSet<int?>();
            for (var attempt = 0; attempt < 20; attempt++)
            {
                var picker = new BlockPicker(new Bitfield(256));
                picker.Recount(null, Bitfield.Full(256));
                first.Add(picker.Pick("a", Bitfield.Full(256)));
            }
            Assert.True(first.Count > 1, "The first request must not be predictable.");
        }

        /// <summary>A peer is only asked for blocks it has and that are still missing.</summary>
        [Fact]
        public void OnlyUsefulBlocksAreRequested()
        {
            var picker = new BlockPicker(Blocks(12, 0, 9));
            Assert.Equal(10, picker.MissingCount);
            var peer = Blocks(12, 0, 5, 9);
            picker.Recount(null, peer);
            Assert.Equal(5, picker.Pick("a", peer));
            Assert.True(picker.Finish(5, "a"));
            Assert.Equal(9, picker.MissingCount);
            Assert.Null(picker.Pick("a", peer));
        }

        /// <summary>At the end each block may be in flight from two different peers, and the slower copy is recognized.</summary>
        [Fact]
        public void LastBlocksAreRequestedFromTwoPeers()
        {
            var picker = new BlockPicker(new Bitfield(2));
            var all = Bitfield.Full(2);
            for (var peer = 0; peer < 3; peer++)
            {
                picker.Recount(null, all);
            }
            var oldest = picker.Pick("a", all);
            Assert.NotNull(oldest);
            Assert.NotEqual(oldest, picker.Pick("b", all));
            Assert.Equal(oldest, picker.Pick("c", all));
            Assert.Equal(1 - oldest, picker.Pick("c", all));
            Assert.Null(picker.Pick("c", all));
            Assert.Null(picker.Pick("a", all));
            Assert.True(picker.Finish(oldest!.Value, "c"));
            Assert.False(picker.Finish(oldest.Value, "a"));
            Assert.Null(picker.Pick("a", all));
            Assert.Equal(1, picker.MissingCount);
        }

        /// <summary>A block is not requested twice while a peer has one that nobody was asked for, but one nobody has does not count.</summary>
        [Fact]
        public void BlocksAreRepeatedOnlyWhenNothingElseCanBeRequested()
        {
            var picker = new BlockPicker(new Bitfield(3));
            var fast = Blocks(3, 0);
            var slow = Blocks(3, 0, 1);
            picker.Recount(null, fast);
            picker.Recount(null, slow);
            Assert.Equal(1, picker.Pick("slow", slow));
            Assert.Equal(0, picker.Pick("slow", slow));
            Assert.Equal(0, picker.Pick("fast", fast));
            picker.Release(1, "slow");
            picker.Release(0, "fast");
            Assert.Null(picker.Pick("fast", fast));
        }

        /// <summary>A failed request returns its block, unless another request for it is still in flight.</summary>
        [Fact]
        public void FailedRequestsReturnTheirBlock()
        {
            var picker = new BlockPicker(new Bitfield(1));
            var all = Bitfield.Full(1);
            picker.Recount(null, all);
            picker.Recount(null, all);
            Assert.Equal(0, picker.Pick("a", all));
            Assert.Equal(0, picker.Pick("b", all));
            picker.Release(0, "a");
            Assert.Null(picker.Pick("b", all));
            picker.Release(0, "b");
            Assert.Equal(0, picker.Pick("b", all));
        }

        /// <summary>Creates a bitfield from block indices.</summary>
        /// <param name="count">The number of blocks.</param>
        /// <param name="held">The held blocks.</param>
        /// <returns>The bitfield.</returns>
        private static Bitfield Blocks(int count, params int[] held)
        {
            var result = new Bitfield(count);
            foreach (var index in held)
            {
                result.Set(index, true);
            }
            return result;
        }
    }
}
