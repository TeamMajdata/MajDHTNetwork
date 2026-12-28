#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>One block assigned to one provider.</summary>
    internal readonly struct BlockLease
    {
        /// <summary>Gets the block index.</summary>
        internal int Index { get; }
        /// <summary>Gets the provider.</summary>
        internal ProviderSlot Provider { get; }

        /// <summary>Creates a lease.</summary>
        /// <param name="index">The block index.</param>
        /// <param name="provider">The provider.</param>
        internal BlockLease(int index, ProviderSlot provider)
        {
            Index = index;
            Provider = provider;
        }
    }
}
