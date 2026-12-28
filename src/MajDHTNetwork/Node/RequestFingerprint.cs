using System;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Fingerprints the operation and body of a request, so a reused identifier with different content is rejected.</summary>
    internal readonly struct RequestFingerprint : IEquatable<RequestFingerprint>
    {
        /// <summary>The operation with its response bit.</summary>
        private readonly byte _kind;
        /// <summary>The body digest.</summary>
        private readonly DigestKey _body;

        /// <summary>Hashes a request body and retains its operation.</summary>
        /// <param name="kind">The operation with its response bit.</param>
        /// <param name="body">The operation body.</param>
        internal RequestFingerprint(byte kind, ReadOnlySpan<byte> body)
        {
            _kind = kind;
            _body = DigestKey.Of(body);
        }

        /// <inheritdoc />
        public bool Equals(RequestFingerprint other)
        {
            return _kind == other._kind && _body.Equals(other._body);
        }

        /// <inheritdoc />
        public override bool Equals(object? obj)
        {
            return obj is RequestFingerprint other && Equals(other);
        }

        /// <inheritdoc />
        public override int GetHashCode()
        {
            return HashCode.Combine(_kind, _body);
        }
    }
}
