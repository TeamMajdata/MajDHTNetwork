using MajDHTNetwork.Node;

#nullable enable

namespace MajDHTNetwork
{
    public sealed partial class MajDHTNode
    {
        /// <inheritdoc cref="DirectRouteTable.HasDirectRoute" />
        internal bool HasDirectRoute(string nodeId, DHTTransport transport)
        {
            return _routes.HasDirectRoute(nodeId, transport);
        }
    }
}
