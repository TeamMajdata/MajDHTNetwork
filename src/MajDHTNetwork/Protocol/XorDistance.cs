using System;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>Assigns node digests to the distance buckets of a routing table.</summary>
    internal static class XorDistance
    {
        /// <summary>The number of distance buckets: one for each possible most significant differing bit.</summary>
        internal const int BucketCount = Crypto.DigestLength * 8;

        /// <summary>Finds the distance bucket of a digest: the position of its most significant bit that differs.</summary>
        /// <param name="self">The digest from which distances are measured.</param>
        /// <param name="other">The other digest.</param>
        /// <returns>The bucket, 255 for the farthest half of all digests, or minus one for equal digests.</returns>
        internal static int Bucket(ReadOnlySpan<byte> self, ReadOnlySpan<byte> other)
        {
            for (var i = 0; i < other.Length; i++)
            {
                var difference = other[i] ^ self[i];
                if (difference == 0)
                {
                    continue;
                }
                var bit = 7;
                while ((difference & (1 << bit)) == 0)
                {
                    bit--;
                }
                return ((Crypto.DigestLength - 1 - i) * 8) + bit;
            }
            return -1;
        }

        /// <summary>Chooses a random digest in a distance bucket.</summary>
        /// <param name="self">The digest from which distances are measured.</param>
        /// <param name="bucket">The bucket, from 0 to 255.</param>
        /// <returns>The digest as a canonical identifier.</returns>
        /// <exception cref="ArgumentOutOfRangeException">There is no such bucket.</exception>
        internal static string RandomInBucket(ReadOnlySpan<byte> self, int bucket)
        {
            if (bucket < 0 || bucket >= BucketCount)
            {
                throw new ArgumentOutOfRangeException(nameof(bucket));
            }
            var position = Crypto.DigestLength - 1 - (bucket / 8);
            var highestBit = 1 << (bucket % 8);
            Span<byte> digest = stackalloc byte[Crypto.DigestLength];
            Crypto.Fill(digest);
            self.Slice(0, position).CopyTo(digest);
            // Below the bit that differs from this node's digest, every bit stays random.
            var difference = highestBit | (digest[position] & (highestBit - 1));
            digest[position] = (byte)(self[position] ^ difference);
            return Crypto.Hex(digest);
        }
    }
}
