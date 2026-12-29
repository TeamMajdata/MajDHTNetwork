using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Tells the peers of a swarm that this node no longer serves the content, so that they stop naming it to others. It is a
    /// courtesy: a peer that misses the message forgets this node after a few minutes.
    /// </summary>
    internal sealed class SwarmDeparture
    {
        /// <summary>The maximum peers told at once.</summary>
        private const int MaxParallelism = 16;
        /// <summary>The maximum peers told when the node stops.</summary>
        private const int MaxShutdownPeers = 64;
        /// <summary>Gets how long a stopping node waits at most for its messages.</summary>
        internal static TimeSpan ShutdownBudget { get; } = TimeSpan.FromSeconds(1);
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The content this node serves.</summary>
        private readonly LocalContentTable _contents;
        /// <summary>The peers this node recently exchanged Have messages with, which may be naming it.</summary>
        private readonly RecentSwarmPeers _recent;
        /// <summary>The authenticated requests to peers.</summary>
        private readonly RequestClient _requests;
        /// <summary>The requests that may outlive the operation that sent them.</summary>
        private readonly DetachedWork _detached;
        /// <summary>The departures whose messages may still be on their way; guarded by the state lock.</summary>
        private readonly List<Task> _pending = new List<Task>();
        /// <summary>Gets how many peers are told at once, which leaves half of the outgoing exchange budget to other requests.</summary>
        private int Parallelism => Math.Max(1, Math.Min(MaxParallelism, _context.Options.MaxConcurrentRequests / 2));

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="contents">The content this node serves.</param>
        /// <param name="recent">The peers this node recently exchanged Have messages with.</param>
        /// <param name="requests">The authenticated requests to peers.</param>
        /// <param name="detached">The requests that may outlive the operation that sent them.</param>
        internal SwarmDeparture(NodeContext context, LocalContentTable contents, RecentSwarmPeers recent, RequestClient requests, DetachedWork detached)
        {
            _context = context;
            _contents = contents;
            _recent = recent;
            _requests = requests;
            _detached = detached;
        }

        /// <summary>Tells the peers of one swarm in the background, unless this node serves the content after all.</summary>
        /// <param name="infoHash">The infohash.</param>
        internal void Leave(string infoHash)
        {
            var peers = _recent.Contacts(infoHash);
            if (peers.Count == 0)
            {
                return;
            }
            var infoHashes = new[] { infoHash };
            Start(peers, async peer =>
            {
                // The content may have been published again meanwhile, and then its new announcement has to stay.
                if (_contents.Find(infoHash) == null)
                {
                    await TellAsync(peer, infoHashes).ConfigureAwait(false);
                }
            });
        }

        /// <summary>
        /// Stops serving everything and tells the peers, for as long as <see cref="ShutdownBudget"/> allows. The node stops right
        /// afterwards, which ends the remaining requests.
        /// </summary>
        /// <returns>Completion after every peer answered or failed, or the time is up.</returns>
        internal async Task LeaveAllAsync()
        {
            var departures = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            var peers = new List<DHTPeer>();
            foreach (var infoHash in _contents.RemoveAll())
            {
                foreach (var peer in _recent.Contacts(infoHash))
                {
                    if (!departures.TryGetValue(peer.NodeId, out var infoHashes))
                    {
                        if (peers.Count >= MaxShutdownPeers)
                        {
                            continue;
                        }
                        infoHashes = new List<string>();
                        departures.Add(peer.NodeId, infoHashes);
                        peers.Add(peer);
                    }
                    if (infoHashes.Count < LeaveMessage.MaxInfoHashes)
                    {
                        infoHashes.Add(infoHash);
                    }
                }
            }
            if (peers.Count != 0)
            {
                Start(peers, peer => TellAsync(peer, departures[peer.NodeId]));
            }
            Task pending;
            lock (_context.Gate)
            {
                pending = Task.WhenAll(_pending);
            }
            if (!pending.IsCompleted)
            {
                await Task.WhenAny(pending, Task.Delay(ShutdownBudget, _context.Lifetime)).ConfigureAwait(false);
            }
        }

        /// <summary>Tells several peers in the background, away from the caller's thread because sealing requests takes time.</summary>
        /// <param name="peers">The peers.</param>
        /// <param name="tell">Tells one peer; never faults.</param>
        private void Start(List<DHTPeer> peers, Func<DHTPeer, Task> tell)
        {
            var work = Task.Run(() => BoundedParallel.ForEachAsync(peers, Parallelism, tell));
            _detached.Track(work);
            lock (_context.Gate)
            {
                _pending.RemoveAll(entry => entry.IsCompleted);
                _pending.Add(work);
            }
        }

        /// <summary>Tells one peer over a direct or already punched path.</summary>
        /// <param name="peer">The peer.</param>
        /// <param name="infoHashes">The infohashes of the content this node no longer serves.</param>
        /// <returns>Completion after the peer answered or failed; never faults.</returns>
        private async Task TellAsync(DHTPeer peer, IReadOnlyList<string> infoHashes)
        {
            try
            {
                using var body = new Wire();
                LeaveMessage.WriteRequest(body, infoHashes);
                using var response = await _requests.RequestAsync(peer, Operation.Leave, body.WrittenMemory, _context.Lifetime, RequestRouting.DirectOnly)
                    .ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Debug, "A swarm peer was not told that this node left: ", exception);
            }
        }
    }
}
