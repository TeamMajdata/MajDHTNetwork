using System;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>
    /// Limits how many evaluations start per time window. A window opens with the first request after the previous one has
    /// elapsed. The caller supplies the time and serializes all calls.
    /// </summary>
    internal sealed class EvaluationBudget
    {
        /// <summary>The evaluations granted per window.</summary>
        private readonly int _limit;
        /// <summary>The length of a window.</summary>
        private readonly TimeSpan _window;
        /// <summary>The start of the current window.</summary>
        private TimeSpan _windowStart;
        /// <summary>The evaluations granted in the current window.</summary>
        private int _granted;

        /// <summary>Creates an unused budget whose first window starts at time zero.</summary>
        /// <param name="limit">The evaluations granted per window.</param>
        /// <param name="window">The length of a window.</param>
        internal EvaluationBudget(int limit, TimeSpan window)
        {
            _limit = limit;
            _window = window;
        }

        /// <summary>Requests one evaluation.</summary>
        /// <param name="now">The time on a clock that never runs backwards.</param>
        /// <returns>Whether the evaluation may run; false once the current window's budget is spent.</returns>
        internal bool TryTake(TimeSpan now)
        {
            if (now - _windowStart >= _window)
            {
                _windowStart = now;
                _granted = 0;
            }
            if (_granted >= _limit)
            {
                return false;
            }
            _granted++;
            return true;
        }
    }
}
