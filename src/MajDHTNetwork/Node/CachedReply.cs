using System;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Coalesces UDP retries and bounds replay retention.</summary>
    internal sealed class CachedReply
    {
        /// <summary>The authenticated operation fingerprint.</summary>
        internal RequestFingerprint Fingerprint { get; }
        /// <summary>The insertion time used for expiry.</summary>
        internal DateTimeOffset Created { get; } = DateTimeOffset.UtcNow;
        /// <summary>The single completion shared by duplicate requests.</summary>
        internal TaskCompletionSource<ReadOnlyMemory<byte>> Completion { get; } = new TaskCompletionSource<ReadOnlyMemory<byte>>(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Creates a pending replay entry.</summary>
        /// <param name="fingerprint">The operation and body fingerprint.</param>
        internal CachedReply(RequestFingerprint fingerprint)
        {
            Fingerprint = fingerprint;
        }
    }
}
