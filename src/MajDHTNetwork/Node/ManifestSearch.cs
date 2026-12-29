using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// The search of a swarm for a manifest. A lookup and the contacts with initial peers supply the peers to ask, each as soon
    /// as it can. What is still running when the manifest is found serves the download.
    /// </summary>
    internal sealed class ManifestSearch : IAsyncDisposable
    {
        /// <summary>The peers in the order in which they are asked; the first <see cref="_asked"/> ones were.</summary>
        private readonly List<DHTPeer> _peers = new List<DHTPeer>();
        /// <summary>The questions whose answers were not looked at yet.</summary>
        private readonly List<Task<HaveAnswer>> _questions = new List<Task<HaveAnswer>>();
        /// <summary>Ends the lookup.</summary>
        private readonly CancellationTokenSource _cancellation;
        /// <summary>The number of peers asked.</summary>
        private int _asked;

        /// <summary>Gets the question to ask the peers.</summary>
        internal HaveRequest Request { get; }
        /// <summary>Gets the lookup of the swarm.</summary>
        internal Task<LookupResult> Lookup { get; }
        /// <summary>Gets whether <see cref="Peers"/> includes the result of the lookup.</summary>
        internal bool IsLookupTaken { get; private set; }
        /// <summary>Gets the schedule of the contacts with initial peers; their results count as obtained at time zero.</summary>
        internal InitialPeers InitialPeers { get; }
        /// <summary>Gets the running contacts with initial peers, each with its result, which never faults.</summary>
        internal Dictionary<InitialPeer, Task<DHTPeer?>> Contacts { get; } = new Dictionary<InitialPeer, Task<DHTPeer?>>();
        /// <summary>Gets the peers found so far.</summary>
        internal IReadOnlyList<DHTPeer> Peers => _peers;
        /// <summary>Gets the peers asked so far by node identifier, each with its answer, which never faults.</summary>
        internal Dictionary<string, Task<HaveAnswer>> Answers { get; } = new Dictionary<string, Task<HaveAnswer>>(StringComparer.Ordinal);
        /// <summary>Gets the authenticated manifest, or null while no peer returned it.</summary>
        internal DHTManifest? Manifest { get; private set; }

        /// <summary>Starts a search that asked nobody yet.</summary>
        /// <param name="request">The question, whose infohash authenticates the manifest.</param>
        /// <param name="lookUp">Starts the lookup of the swarm.</param>
        /// <param name="initialPeers">The schedule of the contacts with initial peers.</param>
        /// <param name="cancellationToken">Cancels the lookup.</param>
        internal ManifestSearch(HaveRequest request, Func<CancellationToken, Task<LookupResult>> lookUp, InitialPeers initialPeers,
            CancellationToken cancellationToken)
        {
            Request = request;
            InitialPeers = initialPeers;
            _cancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            Lookup = lookUp(_cancellation.Token);
        }

        /// <summary>Collects the peers and answers that arrived.</summary>
        internal void TakeResults()
        {
            foreach (var initial in new List<InitialPeer>(Contacts.Keys))
            {
                var contact = Contacts[initial];
                if (contact.IsCompleted)
                {
                    Contacts.Remove(initial);
                    InitialPeers.Record(initial, contact.Result?.NodeId, TimeSpan.Zero);
                    AddFirst(contact.Result);
                }
            }
            if (!IsLookupTaken && Lookup.Status == TaskStatus.RanToCompletion)
            {
                IsLookupTaken = true;
                _peers.AddRange(Lookup.Result.Peers.FindAll(peer => !_peers.Exists(known => known.NodeId == peer.NodeId)));
            }
            foreach (var question in _questions.FindAll(question => question.IsCompleted))
            {
                _questions.Remove(question);
                Manifest ??= question.Result.Response?.Manifest;
            }
        }

        /// <summary>Selects the next peer to ask.</summary>
        /// <param name="limit">The most questions in flight.</param>
        /// <returns>The peer, or null if there is none or no room for another question.</returns>
        internal DHTPeer? NextPeer(int limit)
        {
            return _asked < _peers.Count && _questions.Count < limit ? _peers[_asked++] : null;
        }

        /// <summary>Notes the question to a peer.</summary>
        /// <param name="peer">The peer.</param>
        /// <param name="answer">Its answer, which never faults.</param>
        internal void AddQuestion(DHTPeer peer, Task<HaveAnswer> answer)
        {
            Answers[peer.NodeId] = answer;
            _questions.Add(answer);
        }

        /// <summary>Lists what may still supply peers or the manifest.</summary>
        /// <returns>The running work, and a lookup that failed, whose failure ends the search.</returns>
        internal List<Task> PendingWork()
        {
            var work = new List<Task>(_questions);
            work.AddRange(Contacts.Values);
            if (!IsLookupTaken)
            {
                work.Add(Lookup);
            }
            return work;
        }

        /// <summary>Ends the lookup, whose result is not needed any more.</summary>
        internal void StopLookup()
        {
            _cancellation.Cancel();
        }

        /// <summary>Ends the lookup and waits for it. The questions and contacts run out by themselves.</summary>
        /// <returns>Completion after the lookup ended.</returns>
        public async ValueTask DisposeAsync()
        {
            StopLookup();
            await Task.WhenAny(Lookup).ConfigureAwait(false);
            // Reading the exception marks it as observed.
            _ = Lookup.Exception;
            _cancellation.Dispose();
        }

        /// <summary>
        /// Puts an initial peer before those that were not asked yet. It is asked even if a lookup returned the same node, which
        /// may have been at an outdated endpoint.
        /// </summary>
        /// <param name="peer">The peer at the endpoint that answered, or null when nobody did.</param>
        private void AddFirst(DHTPeer? peer)
        {
            if (peer == null)
            {
                return;
            }
            var known = _peers.FindIndex(other => other.NodeId == peer.NodeId);
            if (known >= 0)
            {
                _peers.RemoveAt(known);
                _asked -= known < _asked ? 1 : 0;
            }
            _peers.Insert(_asked, peer);
        }
    }
}
