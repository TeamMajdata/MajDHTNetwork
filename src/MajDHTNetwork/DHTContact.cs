using System;
using System.Collections.Generic;
using System.IO;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>
    /// A self-signed node contact: identity keys and the hinted Traversal nodes the owner is registered with. A contact never
    /// carries the owner's own endpoints; the nodes that exchange packets with the owner observe them and pair them with the
    /// contact in a <see cref="DHTPeer"/>. Contacts of all nodes are alike: there are no roles, and only an answer shows
    /// whether a node can be reached.
    /// </summary>
    public sealed class DHTContact
    {
        /// <summary>The maximum accepted signed payload length.</summary>
        public const int MaxPayloadLength = 1024;
        /// <summary>The maximum accepted encoded contact length, including framing and signature.</summary>
        public const int MaxEncodedLength = 1100;
        /// <summary>The maximum number of embedded hints.</summary>
        public const int MaxHints = 3;
        /// <summary>The lease of a contact unless its creator asks for another one.</summary>
        private static readonly TimeSpan s_defaultLifetime = TimeSpan.FromDays(1);
        /// <summary>The maximum number of distinct contacts whose verification is cached process-wide.</summary>
        private const int CacheCapacity = 512;
        /// <summary>
        /// The verified contacts keyed by their exact bytes, so the sender of every request and the contacts repeated across
        /// lookups are parsed, signature-checked and allocated once instead of on every packet.
        /// </summary>
        private static readonly EncodedCache<DHTContact> s_cache = new EncodedCache<DHTContact>(CacheCapacity,
            static encoded => new DHTContact(encoded), static (contact, encoded) => !contact.IsExpired && contact.Encoded.SequenceEqual(encoded));
        /// <summary>The immutable canonical contact bytes.</summary>
        private readonly byte[] _encoded;
        /// <summary>The signing public key.</summary>
        private readonly ReadOnlyMemory<byte> _signingKey;
        /// <summary>The agreement public key.</summary>
        private readonly ReadOnlyMemory<byte> _agreementKey;
        /// <summary>The cached node digest used for allocation-free routing comparisons.</summary>
        private readonly byte[] _nodeHash;
        /// <summary>The validated hints.</summary>
        private readonly DHTTraversalNode[] _hints;

        /// <summary>Gets the stable node fingerprint.</summary>
        public string NodeId { get; }
        /// <summary>
        /// Gets the Traversal nodes the owner holds live registrations with, each at the endpoints the owner reached it at. A
        /// requester that cannot reach the owner directly punches through them.
        /// </summary>
        public IReadOnlyList<DHTTraversalNode> Hints => _hints;
        /// <summary>
        /// Gets the identity work of the contact owner: the leading zero bits of Argon2id over its node digest. It is evaluated
        /// once per process and cached; while the process-wide evaluation budget is spent, an unevaluated identity reports zero.
        /// Nodes reject contacts below their configured difficulty.
        /// </summary>
        public int IdentityWork => IdentityPuzzle.Work(NodeId, _nodeHash);
        /// <summary>Gets the owner's strictly increasing issue sequence; a higher value supersedes a lower one.</summary>
        public long Sequence { get; }
        /// <summary>Gets the expiry of this contact.</summary>
        public DateTimeOffset ExpiresAt { get; }
        /// <summary>Gets whether the contact lease is still valid.</summary>
        public bool IsExpired => ExpiresAt <= DateTimeOffset.UtcNow;
        /// <summary>Gets a borrowed view of the owned immutable signed contact.</summary>
        public ReadOnlySpan<byte> Encoded => _encoded;
        /// <summary>Gets the cached node digest without allocation.</summary>
        public ReadOnlySpan<byte> NodeHash => _nodeHash;
        /// <summary>Gets the signing public key for protocol verification.</summary>
        public ReadOnlyMemory<byte> SigningKey => _signingKey;
        /// <summary>Gets the agreement public key for envelope encryption.</summary>
        public ReadOnlyMemory<byte> AgreementKey => _agreementKey;

        /// <summary>Parses and verifies canonical contact bytes.</summary>
        /// <param name="encoded">The signed bytes.</param>
        /// <exception cref="InvalidDataException">The contact is malformed, expired or forged.</exception>
        internal DHTContact(ReadOnlyMemory<byte> encoded)
        {
            if (encoded.Length > MaxEncodedLength)
            {
                throw new InvalidDataException("Oversized node contact.");
            }
            _encoded = encoded.ToArray();
            using var wrapper = new Wire(_encoded);
            var payload = wrapper.Bytes(MaxPayloadLength);
            var signature = wrapper.Bytes(64);
            wrapper.End();
            using var wire = new Wire(payload);
            if (!wire.Tag(ProtocolTags.Contact))
            {
                throw new InvalidDataException("Unsupported contact version.");
            }
            _signingKey = wire.Bytes(32);
            _agreementKey = wire.Bytes(32);
            Sequence = wire.Long();
            var expiry = wire.Long();
            var hintCount = wire.Long();
            if (hintCount < 0 || hintCount > MaxHints)
            {
                throw new InvalidDataException("Invalid contact hint count.");
            }
            _hints = new DHTTraversalNode[hintCount];
            for (var index = 0; index < _hints.Length; index++)
            {
                _hints[index] = DHTTraversalNode.Read(wire);
            }
            wire.End();
            _nodeHash = Crypto.Hash(_signingKey.Span);
            NodeId = Crypto.Hex(_nodeHash);
            var hasInvalidFields = _signingKey.Length != 32 || _agreementKey.Length != 32 || Sequence < 0;
            var hasInvalidLifetime = expiry <= DateTimeOffset.UtcNow.ToUnixTimeSeconds()
                || expiry > DateTimeOffset.UtcNow.AddDays(2).ToUnixTimeSeconds();
            if (hasInvalidFields || hasInvalidLifetime || !HasValidHints() || !Crypto.Verify(_signingKey, payload, signature))
            {
                throw new InvalidDataException("Invalid, expired or forged node contact.");
            }
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(expiry);
        }

        /// <summary>Gets the verified contact for canonical bytes, reusing the cached instance when the same bytes were verified before.</summary>
        /// <param name="encoded">The borrowed signed bytes; they are never retained.</param>
        /// <returns>The verified, unexpired contact.</returns>
        /// <exception cref="InvalidDataException">The contact is malformed, expired or forged.</exception>
        public static DHTContact Parse(ReadOnlyMemory<byte> encoded)
        {
            if (encoded.Length > MaxEncodedLength)
            {
                throw new InvalidDataException("Oversized node contact.");
            }
            return s_cache.Get(encoded);
        }

        /// <summary>Creates a signed contact.</summary>
        /// <param name="identity">The contact owner.</param>
        /// <param name="hints">At most three distinct Traversal nodes other than the owner.</param>
        /// <param name="lifetime">The requested lease, at most two days.</param>
        /// <returns>A verified contact.</returns>
        /// <exception cref="InvalidDataException">The resulting contact violates the contact rules.</exception>
        public static DHTContact Create(DHTIdentity identity, IReadOnlyList<DHTTraversalNode> hints, TimeSpan lifetime)
        {
            using var payload = new Wire();
            payload.Put(ProtocolTags.Contact);
            payload.Put(identity.PublicKey);
            payload.Put(identity.AgreementPublicKey);
            payload.PutLong(identity.NextSequence());
            payload.PutLong(DateTimeOffset.UtcNow.Add(lifetime).ToUnixTimeSeconds());
            payload.PutLong(hints.Count);
            foreach (var hint in hints)
            {
                hint.Write(payload);
            }
            using var wrapper = new Wire();
            wrapper.Put(payload.WrittenSpan);
            wrapper.Put(identity.Sign(payload.WrittenMemory));
            return new DHTContact(wrapper.WrittenMemory);
        }

        /// <summary>Creates a signed contact with a one-day lease.</summary>
        /// <param name="identity">The contact owner.</param>
        /// <param name="hints">At most three distinct Traversal nodes other than the owner, or null for none.</param>
        /// <returns>A verified contact.</returns>
        /// <exception cref="InvalidDataException">The resulting contact violates the contact rules.</exception>
        public static DHTContact Create(DHTIdentity identity, IReadOnlyList<DHTTraversalNode>? hints = null)
        {
            return Create(identity, hints ?? Array.Empty<DHTTraversalNode>(), s_defaultLifetime);
        }

        /// <summary>Checks whether two contacts advertise the same hints.</summary>
        /// <param name="other">The other contact.</param>
        /// <returns>Whether only the sequence, lease or signature differ.</returns>
        public bool SameAdvertisement(DHTContact other)
        {
            if (_hints.Length != other._hints.Length)
            {
                return false;
            }
            for (var index = 0; index < _hints.Length; index++)
            {
                if (!_hints[index].IsSame(other._hints[index]))
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Validates that the hints name distinct nodes other than the owner.</summary>
        /// <returns>Whether the hints are consistent.</returns>
        private bool HasValidHints()
        {
            for (var index = 0; index < _hints.Length; index++)
            {
                if (_hints[index].NodeId == NodeId)
                {
                    return false;
                }
                for (var previous = 0; previous < index; previous++)
                {
                    if (_hints[previous].NodeId == _hints[index].NodeId)
                    {
                        return false;
                    }
                }
            }
            return true;
        }
    }
}
