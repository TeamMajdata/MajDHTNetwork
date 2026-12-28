using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>The response of a direct exchange and the observed endpoint it proved, if any.</summary>
    internal readonly struct DirectExchange
    {
        /// <summary>Gets the encrypted response in its received frame, which the consumer releases.</summary>
        internal OwnedMemory Response { get; }
        /// <summary>Gets the observed endpoint that answered, or null for punched routes and hosted bindings.</summary>
        internal DHTEndpoint? Observed { get; }

        /// <summary>Creates a direct exchange result.</summary>
        /// <param name="response">The encrypted response in its received frame.</param>
        /// <param name="observed">The observed endpoint that answered, or null.</param>
        internal DirectExchange(OwnedMemory response, DHTEndpoint? observed)
        {
            Response = response;
            Observed = observed;
        }
    }
}
