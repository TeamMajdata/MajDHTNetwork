using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>One running exchange of a race between direct routes.</summary>
    internal sealed class DirectAttempt
    {
        /// <summary>Gets the route in use.</summary>
        internal DirectCandidate Candidate { get; }
        /// <summary>Gets the pending exchange.</summary>
        internal Task<DirectExchange> Work { get; }

        /// <summary>Creates an attempt.</summary>
        /// <param name="candidate">The route in use.</param>
        /// <param name="work">The pending exchange.</param>
        internal DirectAttempt(DirectCandidate candidate, Task<DirectExchange> work)
        {
            Candidate = candidate;
            Work = work;
        }
    }
}
