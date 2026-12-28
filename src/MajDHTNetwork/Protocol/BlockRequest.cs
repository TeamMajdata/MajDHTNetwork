using System;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The decoded arguments of a Block request.</summary>
    public readonly struct BlockRequest
    {
        /// <summary>Gets the lowercase infohash of the content whose block is requested.</summary>
        public string InfoHash { get; }
        /// <summary>Gets the block index, which the receiver still checks against the content's block count.</summary>
        public int Index { get; }

        /// <summary>Creates the arguments of a Block request.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="index">The block index.</param>
        /// <exception cref="ArgumentNullException">The infohash is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">No manifest can describe a block with this index.</exception>
        public BlockRequest(string infoHash, int index)
        {
            InfoHash = infoHash ?? throw new ArgumentNullException(nameof(infoHash));
            if (index < 0 || index >= DHTManifest.MaxBlocks)
            {
                throw new ArgumentOutOfRangeException(nameof(index));
            }
            Index = index;
        }
    }
}
