#nullable enable

using System;
using System.Collections.Generic;

namespace MajDHTNetwork.Tests
{
    /// <summary>A routing table that retains nobody, so that its node never refers other nodes to those it met.</summary>
    internal sealed class EmptyRoutingTable : IDHTRoutingTable
    {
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
            return Array.Empty<DHTPeer>();
        }
    }
}
