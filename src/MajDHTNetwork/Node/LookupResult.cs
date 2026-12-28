using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Keeps the validated result of one lookup or lookup round.</summary>
    internal sealed class LookupResult
    {
        /// <summary>The closest returned contacts.</summary>
        internal List<DHTPeer> Peers { get; }
        /// <summary>The matching signed publication, if any.</summary>
        internal DHTRecord? Record { get; }
        /// <summary>The live content-provider contacts.</summary>
        internal List<DHTPeer> Providers { get; }

        /// <summary>Creates a lookup result snapshot.</summary>
        /// <param name="peers">The closest peers.</param>
        /// <param name="record">The matching record.</param>
        /// <param name="providers">The known providers.</param>
        internal LookupResult(List<DHTPeer> peers, DHTRecord? record, List<DHTPeer> providers)
        {
            Peers = peers;
            Record = record;
            Providers = providers;
        }
    }
}
