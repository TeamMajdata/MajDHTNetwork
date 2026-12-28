using System;
using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The decoded result of a Find request.</summary>
    public readonly struct FindResponse
    {
        /// <summary>Gets the signed record matching a <see cref="FindMode.Record"/> target, or null.</summary>
        public DHTRecord? Record { get; }
        /// <summary>Gets the verified peers nearest to the target, each at the endpoints the responder observed, owned by the caller.</summary>
        public List<DHTPeer> Peers { get; }
        /// <summary>Gets the verified providers, each at the endpoints the responder observed, owned by the caller.</summary>
        public List<DHTPeer> Providers { get; }

        /// <summary>Creates a Find result.</summary>
        /// <param name="record">The matching record, or null.</param>
        /// <param name="peers">The nearest peers.</param>
        /// <param name="providers">The providers.</param>
        /// <exception cref="ArgumentNullException">A list is null.</exception>
        public FindResponse(DHTRecord? record, List<DHTPeer> peers, List<DHTPeer> providers)
        {
            Record = record;
            Peers = peers ?? throw new ArgumentNullException(nameof(peers));
            Providers = providers ?? throw new ArgumentNullException(nameof(providers));
        }
    }
}
