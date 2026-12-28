using System;
using System.Buffers.Binary;
using System.Net;

#nullable enable

namespace MajDHTNetwork.Transport
{
    /// <summary>Identifies a UDP exchange by its pinned source and complete request digest.</summary>
    internal readonly struct UdpExchangeKey : IEquatable<UdpExchangeKey>
    {
        /// <summary>The pinned remote address, or null for the default key.</summary>
        private readonly IPAddress? _address;
        /// <summary>The pinned remote port.</summary>
        private readonly int _port;
        /// <summary>The first digest word.</summary>
        private readonly ulong _first;
        /// <summary>The second digest word.</summary>
        private readonly ulong _second;
        /// <summary>The third digest word.</summary>
        private readonly ulong _third;
        /// <summary>The fourth digest word.</summary>
        private readonly ulong _fourth;

        /// <summary>Copies the correlation fields without retaining a received datagram.</summary>
        /// <param name="endpoint">The observed or explicitly pinned endpoint.</param>
        /// <param name="digest">The 32-byte sealed-request digest.</param>
        /// <exception cref="ArgumentOutOfRangeException">The digest is shorter than 32 bytes.</exception>
        internal UdpExchangeKey(IPEndPoint endpoint, ReadOnlySpan<byte> digest)
        {
            _address = endpoint.Address;
            _port = endpoint.Port;
            _first = BinaryPrimitives.ReadUInt64BigEndian(digest);
            _second = BinaryPrimitives.ReadUInt64BigEndian(digest.Slice(8));
            _third = BinaryPrimitives.ReadUInt64BigEndian(digest.Slice(16));
            _fourth = BinaryPrimitives.ReadUInt64BigEndian(digest.Slice(24));
        }

        /// <inheritdoc />
        public bool Equals(UdpExchangeKey other)
        {
            var hasSameEndpoint = _port == other._port && object.Equals(_address, other._address);
            var hasSameDigest = _first == other._first && _second == other._second
                && _third == other._third && _fourth == other._fourth;
            return hasSameEndpoint && hasSameDigest;
        }

        /// <inheritdoc />
        public override bool Equals(object? obj)
        {
            return obj is UdpExchangeKey other && Equals(other);
        }

        /// <inheritdoc />
        public override int GetHashCode()
        {
            return HashCode.Combine(_address, _port, _first, _second, _third, _fourth);
        }
    }
}
