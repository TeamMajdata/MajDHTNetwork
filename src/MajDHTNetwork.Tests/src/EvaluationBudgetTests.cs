#nullable enable

using System;
using MajDHTNetwork.Protocol;
using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks the evaluation budget at chosen times, independently of the clock and speed of the host.</summary>
    [Trait("Category", "Security")]
    public sealed class EvaluationBudgetTests
    {
        /// <summary>The evaluations granted per window.</summary>
        private const int Limit = 3;

        /// <summary>Grants exactly the limit within a window and the full limit again once the window has elapsed.</summary>
        [Fact]
        public void EveryWindowGrantsTheLimit()
        {
            var budget = CreateBudget();

            Assert.Equal(Limit, TakeAll(budget, 10_000));
            Assert.Equal(0, TakeAll(budget, 10_500));
            Assert.Equal(0, TakeAll(budget, 10_999));
            Assert.Equal(Limit, TakeAll(budget, 11_000));
            Assert.Equal(0, TakeAll(budget, 11_999));
        }

        /// <summary>Counts from the first request after the previous window, so requests spread over one window share its limit.</summary>
        [Fact]
        public void WindowsOpenWithTheirFirstRequest()
        {
            var budget = CreateBudget();

            Assert.True(budget.TryTake(TimeSpan.FromMilliseconds(10_900)));
            Assert.True(budget.TryTake(TimeSpan.FromMilliseconds(11_100)));
            Assert.Equal(1, TakeAll(budget, 11_899));
            Assert.Equal(Limit, TakeAll(budget, 11_900));
        }

        /// <summary>Counts requests that arrive before the first full window has elapsed from time zero.</summary>
        [Fact]
        public void FirstWindowStartsAtZero()
        {
            var budget = CreateBudget();

            Assert.Equal(Limit, TakeAll(budget, 0));
            Assert.Equal(0, TakeAll(budget, 999));
            Assert.Equal(Limit, TakeAll(budget, 1_000));
        }

        /// <summary>Grants no more than the limit after a long idle time.</summary>
        [Fact]
        public void UnusedEvaluationsAreNotSavedUp()
        {
            var budget = CreateBudget();

            Assert.True(budget.TryTake(TimeSpan.FromMilliseconds(1_000)));
            Assert.Equal(Limit, TakeAll(budget, 3_600_000));
        }

        /// <summary>Creates a budget with a window of one second.</summary>
        /// <returns>The budget.</returns>
        private static EvaluationBudget CreateBudget()
        {
            return new EvaluationBudget(Limit, TimeSpan.FromSeconds(1));
        }

        /// <summary>Requests more evaluations at one time than any window grants.</summary>
        /// <param name="budget">The budget.</param>
        /// <param name="milliseconds">The time of all requests.</param>
        /// <returns>The number of granted evaluations.</returns>
        private static int TakeAll(EvaluationBudget budget, int milliseconds)
        {
            var granted = 0;
            for (var request = 0; request < Limit * 3; request++)
            {
                if (budget.TryTake(TimeSpan.FromMilliseconds(milliseconds)))
                {
                    granted++;
                }
            }
            return granted;
        }
    }
}
