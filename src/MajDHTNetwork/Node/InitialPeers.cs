using System;
using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Decides when a download contacts the endpoints it was told to start with. It does so again as long as their nodes do not
    /// take part, because without a DHT nobody else could bring them back. The caller passes the time of the download and
    /// serializes the calls.
    /// </summary>
    internal sealed class InitialPeers
    {
        /// <summary>The endpoints.</summary>
        private readonly IReadOnlyList<InitialPeer> _peers;
        /// <summary>The most endpoints contacted at once.</summary>
        private readonly int _parallelism;

        /// <summary>Creates a schedule in which every endpoint is due.</summary>
        /// <param name="peers">The endpoints, the most important one first.</param>
        /// <param name="parallelism">The most endpoints to contact at once.</param>
        internal InitialPeers(IReadOnlyList<InitialPeer> peers, int parallelism)
        {
            _peers = peers;
            _parallelism = parallelism;
        }

        /// <summary>Selects the endpoints to contact now, and counts them as being contacted.</summary>
        /// <param name="now">The current time.</param>
        /// <param name="interval">The time between two contacts with one endpoint.</param>
        /// <param name="isWanted">Checks whether a node that answered before should be contacted again.</param>
        /// <param name="due">Receives the endpoints.</param>
        internal void TakeDue(TimeSpan now, TimeSpan interval, Predicate<string> isWanted, List<InitialPeer> due)
        {
            var room = Room();
            foreach (var peer in _peers)
            {
                if (room == 0)
                {
                    return;
                }
                if (IsWaiting(peer, isWanted) && now >= NextContact(peer, interval))
                {
                    peer.IsBeingContacted = true;
                    due.Add(peer);
                    room--;
                }
            }
        }

        /// <summary>Finds the next time at which an endpoint is due even if nothing changes.</summary>
        /// <param name="interval">The time between two contacts with one endpoint.</param>
        /// <param name="isWanted">Checks whether a node that answered before should be contacted again.</param>
        /// <returns>The time, or the largest value if there is none.</returns>
        internal TimeSpan NextDue(TimeSpan interval, Predicate<string> isWanted)
        {
            var next = TimeSpan.MaxValue;
            if (Room() == 0)
            {
                return next;
            }
            foreach (var peer in _peers)
            {
                if (IsWaiting(peer, isWanted) && NextContact(peer, interval) < next)
                {
                    next = NextContact(peer, interval);
                }
            }
            return next;
        }

        /// <summary>Records the outcome of a contact.</summary>
        /// <param name="peer">The endpoint.</param>
        /// <param name="nodeId">The node identifier of whoever answered, or null when nobody did.</param>
        /// <param name="now">The current time.</param>
        internal void Record(InitialPeer peer, string? nodeId, TimeSpan now)
        {
            peer.IsBeingContacted = false;
            peer.LastContact = now;
            peer.NodeId = nodeId ?? peer.NodeId;
        }

        /// <summary>Puts the first contacts off, as if every endpoint had just been contacted.</summary>
        /// <param name="now">The current time.</param>
        internal void Postpone(TimeSpan now)
        {
            foreach (var peer in _peers)
            {
                peer.LastContact ??= now;
            }
        }

        /// <summary>Counts how many more endpoints may be contacted.</summary>
        /// <returns>The number, which is not negative.</returns>
        private int Room()
        {
            var room = _parallelism;
            foreach (var peer in _peers)
            {
                if (peer.IsBeingContacted)
                {
                    room--;
                }
            }
            return Math.Max(0, room);
        }

        /// <summary>Checks whether an endpoint is to be contacted once it is due.</summary>
        /// <param name="peer">The endpoint.</param>
        /// <param name="isWanted">Checks whether a node that answered before should be contacted again.</param>
        /// <returns>Whether nobody is contacting it and nobody unwanted answered there.</returns>
        private static bool IsWaiting(InitialPeer peer, Predicate<string> isWanted)
        {
            return !peer.IsBeingContacted && (peer.NodeId == null || isWanted(peer.NodeId));
        }

        /// <summary>Finds the time from which an endpoint may be contacted.</summary>
        /// <param name="peer">The endpoint.</param>
        /// <param name="interval">The time between two contacts with it.</param>
        /// <returns>The time.</returns>
        private static TimeSpan NextContact(InitialPeer peer, TimeSpan interval)
        {
            return peer.LastContact == null ? TimeSpan.Zero : peer.LastContact.Value + interval;
        }
    }
}
