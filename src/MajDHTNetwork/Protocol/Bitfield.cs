using System;
using System.IO;
using System.Runtime.InteropServices;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>
    /// Records which blocks of a content are held. On the wire the first block is the highest bit of the first byte, as in
    /// BitTorrent. Instances are not synchronized.
    /// </summary>
    public sealed class Bitfield
    {
        /// <summary>The packed bits; unused trailing bits are always clear.</summary>
        private readonly byte[] _bits;

        /// <summary>Gets the number of blocks.</summary>
        public int Count { get; }
        /// <summary>Gets the number of held blocks.</summary>
        public int HeldCount { get; private set; }
        /// <summary>Gets whether every block is held.</summary>
        public bool IsComplete => HeldCount == Count;
        /// <summary>Gets the packed bits without copying them.</summary>
        public ReadOnlySpan<byte> Bytes => _bits;

        /// <summary>Creates an empty bitfield.</summary>
        /// <param name="count">The number of blocks, from 1 to <see cref="DHTManifest.MaxBlocks"/>.</param>
        /// <exception cref="ArgumentOutOfRangeException">The block count is outside the protocol limits.</exception>
        public Bitfield(int count)
        {
            if (count < 1 || count > DHTManifest.MaxBlocks)
            {
                throw new ArgumentOutOfRangeException(nameof(count));
            }
            Count = count;
            _bits = new byte[(count + 7) / 8];
        }

        /// <summary>Creates a bitfield in which every block is held.</summary>
        /// <param name="count">The number of blocks.</param>
        /// <returns>The complete bitfield.</returns>
        /// <exception cref="ArgumentOutOfRangeException">The block count is outside the protocol limits.</exception>
        public static Bitfield Full(int count)
        {
            var result = new Bitfield(count);
            result._bits.AsSpan().Fill(0xff);
            result._bits[result._bits.Length - 1] &= UsedBitsOfLastByte(count);
            result.HeldCount = count;
            return result;
        }

        /// <summary>Checks whether a block is held.</summary>
        /// <param name="index">The block index.</param>
        /// <returns>Whether the block is held.</returns>
        /// <exception cref="ArgumentOutOfRangeException">The index is outside the bitfield.</exception>
        public bool Has(int index)
        {
            CheckIndex(index);
            return (_bits[index >> 3] & (0x80 >> (index & 7))) != 0;
        }

        /// <summary>Marks a block as held or missing.</summary>
        /// <param name="index">The block index.</param>
        /// <param name="held">Whether the block is held.</param>
        /// <returns>Whether the bit changed.</returns>
        /// <exception cref="ArgumentOutOfRangeException">The index is outside the bitfield.</exception>
        public bool Set(int index, bool held)
        {
            if (Has(index) == held)
            {
                return false;
            }
            _bits[index >> 3] ^= (byte)(0x80 >> (index & 7));
            HeldCount += held ? 1 : -1;
            return true;
        }

        /// <summary>Checks whether some block is held in both bitfields.</summary>
        /// <param name="other">A bitfield of the same content.</param>
        /// <returns>Whether the bitfields have a held block in common.</returns>
        /// <exception cref="ArgumentException">The bitfields describe different numbers of blocks.</exception>
        public bool Overlaps(Bitfield other)
        {
            if (other.Count != Count)
            {
                throw new ArgumentException("The bitfields describe different numbers of blocks.", nameof(other));
            }
            // Eight bytes at a time, because a download compares the bitfields of all its peers whenever it schedules.
            var words = MemoryMarshal.Cast<byte, ulong>(_bits);
            var otherWords = MemoryMarshal.Cast<byte, ulong>(other._bits);
            for (var index = 0; index < words.Length; index++)
            {
                if ((words[index] & otherWords[index]) != 0)
                {
                    return true;
                }
            }
            for (var index = words.Length * sizeof(ulong); index < _bits.Length; index++)
            {
                if ((_bits[index] & other._bits[index]) != 0)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Creates an independent copy.</summary>
        /// <returns>The copy.</returns>
        public Bitfield Clone()
        {
            var copy = new Bitfield(Count);
            _bits.AsSpan().CopyTo(copy._bits);
            copy.HeldCount = HeldCount;
            return copy;
        }

        /// <summary>Decodes a bitfield.</summary>
        /// <param name="bytes">The packed bits.</param>
        /// <param name="count">The number of blocks it must describe.</param>
        /// <returns>The owned bitfield.</returns>
        /// <exception cref="InvalidDataException">The length differs from the block count or an unused trailing bit is set.</exception>
        /// <exception cref="ArgumentOutOfRangeException">The block count is outside the protocol limits.</exception>
        public static Bitfield Parse(ReadOnlySpan<byte> bytes, int count)
        {
            var result = new Bitfield(count);
            if (bytes.Length != result._bits.Length || (bytes[bytes.Length - 1] & ~UsedBitsOfLastByte(count)) != 0)
            {
                throw new InvalidDataException("The bitfield does not match the block count.");
            }
            bytes.CopyTo(result._bits);
            foreach (var value in result._bits)
            {
                for (var rest = (int)value; rest != 0; rest &= rest - 1)
                {
                    result.HeldCount++;
                }
            }
            return result;
        }

        /// <summary>Gets the mask of the bits that describe blocks in the last byte.</summary>
        /// <param name="count">The number of blocks.</param>
        /// <returns>The mask.</returns>
        private static byte UsedBitsOfLastByte(int count)
        {
            return (byte)(0xff << ((8 - (count & 7)) & 7));
        }

        /// <summary>Rejects an index outside the bitfield.</summary>
        /// <param name="index">The block index.</param>
        /// <exception cref="ArgumentOutOfRangeException">The index is outside the bitfield.</exception>
        private void CheckIndex(int index)
        {
            if (index < 0 || index >= Count)
            {
                throw new ArgumentOutOfRangeException(nameof(index));
            }
        }
    }
}
