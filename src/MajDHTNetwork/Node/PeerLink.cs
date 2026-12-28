using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Groups the parts that a component needs to exchange authenticated requests with peers.</summary>
    internal sealed class PeerLink
    {
        /// <summary>Gets the options, identity, state lock and lifetime shared by the node.</summary>
        internal NodeContext Context { get; }
        /// <summary>Gets the owned socket listeners and exchange implementation.</summary>
        internal SocketTransport Transport { get; }
        /// <summary>Gets the signed local contact and the evidence it is built from.</summary>
        internal LocalContactState Contact { get; }
        /// <summary>Gets the authenticated exchange with one peer endpoint.</summary>
        internal PeerExchange Exchange { get; }
        /// <summary>Gets the transmission statistics of contacted peers.</summary>
        internal PeerStatisticsStore Statistics { get; }

        /// <summary>Groups the parts of one node.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="transport">The owned socket listeners and exchange implementation.</param>
        /// <param name="contact">The signed local contact and the evidence it is built from.</param>
        /// <param name="exchange">The authenticated exchange with one peer endpoint.</param>
        /// <param name="statistics">The transmission statistics of contacted peers.</param>
        internal PeerLink(NodeContext context, SocketTransport transport, LocalContactState contact, PeerExchange exchange,
            PeerStatisticsStore statistics)
        {
            Context = context;
            Transport = transport;
            Contact = contact;
            Exchange = exchange;
            Statistics = statistics;
        }
    }
}
