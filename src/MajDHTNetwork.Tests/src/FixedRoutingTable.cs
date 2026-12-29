#nullable enable

using System.Collections.Generic;

namespace MajDHTNetwork.Tests
{
    /// <summary>A routing table that always refers to the same peers, so that a test decides whom a node asks in lookups.</summary>
    internal sealed class FixedRoutingTable : IDHTRoutingTable
    {
        /// <summary>The peers.</summary>
        private readonly IReadOnlyList<DHTPeer> _peers;

        /// <summary>Creates a table.</summary>
        /// <param name="peers">The peers it refers to.</param>
        internal FixedRoutingTable(IReadOnlyList<DHTPeer> peers)
        {
            _peers = peers;
        }

        /// <inheritdoc />
        public void Initialize(string localNodeId, int bucketSize)
        {
        }

        /// <inheritdoc />
        public void Observe(DHTContact contact, DHTEndpoint? observed)
        {
        }

        /// <inheritdoc />
        public void ReportFailure(string nodeId)
        {
        }

        /// <inheritdoc />
        public IReadOnlyList<DHTPeer> Closest(string routingId, int count)
        {
            return _peers;
        }
    }
}
