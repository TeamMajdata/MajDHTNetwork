#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds one provider's per-download counters under the scheduling lock.</summary>
    internal sealed class ProviderSlot
    {
        /// <summary>Gets the provider contact.</summary>
        internal DHTPeer Peer { get; }
        /// <summary>Gets the provider's position in discovery order, used for rotation.</summary>
        internal int Ordinal { get; }
        /// <summary>Gets whether the provider is this node.</summary>
        internal bool IsLocal { get; }
        /// <summary>Gets or sets the number of requests in flight.</summary>
        internal int InFlight { get; set; }
        /// <summary>Gets or sets the number of failed blocks.</summary>
        internal int Failures { get; set; }

        /// <summary>Creates a provider slot.</summary>
        /// <param name="peer">The provider contact.</param>
        /// <param name="ordinal">The discovery order.</param>
        /// <param name="isLocal">Whether the provider is this node.</param>
        internal ProviderSlot(DHTPeer peer, int ordinal, bool isLocal)
        {
            Peer = peer;
            Ordinal = ordinal;
            IsLocal = isLocal;
        }
    }
}
