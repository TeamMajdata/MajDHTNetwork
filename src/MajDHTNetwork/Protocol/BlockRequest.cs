using System;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The decoded arguments of a Block request.</summary>
    public readonly struct BlockRequest
    {
        /// <summary>Gets the signed record whose block is requested.</summary>
        public DHTRecord Record { get; }
        /// <summary>Gets the block index, within the record's block count.</summary>
        public int Index { get; }

        /// <summary>Creates the arguments of a Block request.</summary>
        /// <param name="record">The signed record.</param>
        /// <param name="index">The block index.</param>
        /// <exception cref="ArgumentNullException">The record is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">The index is outside the record's block count.</exception>
        public BlockRequest(DHTRecord record, int index)
        {
            Record = record ?? throw new ArgumentNullException(nameof(record));
            if (index < 0 || index >= record.BlockCount)
            {
                throw new ArgumentOutOfRangeException(nameof(index));
            }
            Index = index;
        }
    }
}
