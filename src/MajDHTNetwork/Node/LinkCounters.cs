using System;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds the mutable transmission counters of one peer or route.</summary>
    internal sealed class LinkCounters
    {
        /// <summary>Gets the number of transmissions.</summary>
        internal long Sent { get; private set; }
        /// <summary>Gets the number of unanswered transmissions.</summary>
        internal long Lost { get; private set; }
        /// <summary>Gets the time of the most recent update.</summary>
        internal DateTimeOffset LastUpdated { get; private set; }
        /// <summary>Gets the loss rate, or zero when nothing was sent.</summary>
        internal double LossRate => Sent == 0 ? 0 : (double)Lost / Sent;

        /// <summary>Adds one exchange's transmissions.</summary>
        /// <param name="counter">The completed exchange's counter.</param>
        /// <param name="now">The update time.</param>
        internal void Add(TransmissionCounter counter, DateTimeOffset now)
        {
            Sent += counter.Sent;
            Lost += counter.Lost;
            LastUpdated = now;
        }
    }
}
