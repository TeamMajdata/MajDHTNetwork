using System;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Identifies a request by its sender digest and correlation identifier without strings.</summary>
    internal readonly struct ReplayKey : IEquatable<ReplayKey>
    {
        /// <summary>The sender's node digest.</summary>
        private readonly DigestKey _sender;
        /// <summary>The first correlation identifier word.</summary>
        private readonly ulong _high;
        /// <summary>The second correlation identifier word.</summary>
        private readonly ulong _low;

        /// <summary>Copies the sender digest and correlation identifier into inline storage.</summary>
        /// <param name="senderHash">The 32-byte sender node digest.</param>
        /// <param name="requestId">The 16-byte correlation identifier.</param>
        internal ReplayKey(ReadOnlySpan<byte> senderHash, ReadOnlySpan<byte> requestId)
        {
            _sender = new DigestKey(senderHash);
            _high = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(requestId);
            _low = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(requestId.Slice(8));
        }

        /// <inheritdoc />
        public bool Equals(ReplayKey other)
        {
            return _high == other._high && _low == other._low && _sender.Equals(other._sender);
        }

        /// <inheritdoc />
        public override bool Equals(object? obj)
        {
            return obj is ReplayKey other && Equals(other);
        }

        /// <inheritdoc />
        public override int GetHashCode()
        {
            return HashCode.Combine(_sender, _high, _low);
        }
    }
}
