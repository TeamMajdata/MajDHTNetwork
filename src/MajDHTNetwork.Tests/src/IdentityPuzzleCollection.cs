#nullable enable

using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>Runs tests that consume the process-wide identity evaluation budget without concurrent tests.</summary>
    [CollectionDefinition(Name, DisableParallelization = true)]
    public sealed class IdentityPuzzleCollection
    {
        /// <summary>The runner collection that exclusively owns the identity evaluation budget.</summary>
        public const string Name = "Exclusive identity puzzle budget";
    }
}
