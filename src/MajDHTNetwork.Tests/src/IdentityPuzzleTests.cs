#nullable enable

using System;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks that floods of fresh identities cannot exhaust the CPU through identity work evaluation.</summary>
    [Collection(IdentityPuzzleCollection.Name)]
    [Trait("Category", "Security")]
    public sealed class IdentityPuzzleTests
    {
        /// <summary>The attempts to spend the budget and use it within the same second.</summary>
        private const int Attempts = 5;

        /// <summary>
        /// Reports zero work for an uncached identity once the budget of the second is spent, and its real work on a later
        /// contact. The test takes the budget without evaluating anything, so the speed of the host does not matter.
        /// </summary>
        /// <returns>Completion after the later contact.</returns>
        [Fact]
        public async Task UncachedEvaluationsAreRateLimited()
        {
            var digest = Array.Empty<byte>();
            var isRefused = false;
            for (var attempt = 0; attempt < Attempts && !isRefused; attempt++)
            {
                // A new second can begin in between; the identity is then evaluated and cached, and another one is tried.
                digest = DigestWithWork();
                for (var evaluation = 0; evaluation < IdentityPuzzle.EvaluationsPerSecond; evaluation++)
                {
                    IdentityPuzzle.TryTakeEvaluation();
                }
                isRefused = IdentityPuzzle.Work(Crypto.Hex(digest), digest) == 0;
            }
            Assert.True(isRefused, "Evaluations beyond the per-second budget must not be computed.");

            await Task.Delay(TimeSpan.FromSeconds(1.1), TestContext.Current.CancellationToken);

            Assert.Equal(IdentityPuzzle.Evaluate(digest), IdentityPuzzle.Work(Crypto.Hex(digest), digest));
        }

        /// <summary>Creates a random node digest whose real work is not zero, so that zero work means a refused evaluation.</summary>
        /// <returns>The digest.</returns>
        private static byte[] DigestWithWork()
        {
            while (true)
            {
                var digest = Crypto.Random(32);
                if (IdentityPuzzle.Evaluate(digest) != 0)
                {
                    return digest;
                }
            }
        }
    }
}
