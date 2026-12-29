using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Downloads the blocks of one content that its destination lacks from the peers of its swarm. Every block is stored, and served to others,
    /// as soon as it is verified, and then written to its place in the destination.
    /// </summary>
    /// <remarks>
    /// One loop decides what to do next and starts it; everything it starts reports back under the lock and wakes the loop. A
    /// request to a peer is never cancelled, because that would close a session that other requests share. When the download
    /// ends first, the answer is discarded.
    /// </remarks>
    internal sealed class SwarmDownload : ISwarmObserver, IDisposable
    {
        /// <summary>The most peers asked at once for the blocks they have.</summary>
        private const int MaxQuestions = SwarmClient.MaxQuestions;
        /// <summary>
        /// The most introduced peers asked at once that never answered, so that false introductions leave room for other questions.
        /// </summary>
        private const int MaxUnprovenQuestions = MaxQuestions / 2;
        /// <summary>Gets how long to send nothing after this node had too many exchanges in flight.</summary>
        private static TimeSpan OwnLimitPause { get; } = TimeSpan.FromMilliseconds(100);
        /// <summary>The way to the swarm.</summary>
        private readonly SwarmLink _link;
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The local content that gains every verified block.</summary>
        private readonly LocalContent _content;
        /// <summary>The destination of the blocks.</summary>
        private readonly BlockDestination _destination;
        /// <summary>The peers that answered this download.</summary>
        private readonly AnsweredPeers _answered;
        /// <summary>Protects the state of the download; never taken around storage, stream or network work.</summary>
        private readonly object _gate = new object();
        /// <summary>The choice of peers and blocks.</summary>
        private readonly SwarmScheduler _scheduler;
        /// <summary>The schedule of the contacts with initial peers.</summary>
        private readonly InitialPeers _initialPeers;
        /// <summary>Checks whether an initial peer that answered before should be contacted again.</summary>
        private readonly Predicate<string> _isMissing;
        /// <summary>Measures the time of the download.</summary>
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        /// <summary>Wakes the loop after a change; at most one wake-up is pending.</summary>
        private readonly SemaphoreSlim _wake = new SemaphoreSlim(0);
        /// <summary>Ends the work on this node once the download ends for any reason.</summary>
        private readonly CancellationTokenSource _cancellation;
        /// <summary>The token of <see cref="_cancellation"/>.</summary>
        private readonly CancellationToken _token;
        /// <summary>The block requests the loop decided to start; used by the loop only.</summary>
        private readonly List<BlockLease> _dueLeases = new List<BlockLease>();
        /// <summary>The peers the loop decided to ask, with what to ask for; used by the loop only.</summary>
        private readonly List<(SwarmPeer Peer, HaveMode Mode)> _dueQuestions = new List<(SwarmPeer Peer, HaveMode Mode)>();
        /// <summary>The initial peers the loop decided to contact; used by the loop only.</summary>
        private readonly List<InitialPeer> _dueContacts = new List<InitialPeer>();
        /// <summary>The search that returned the manifest, or null if it was known before.</summary>
        private ManifestSearch? _search;
        /// <summary>Whether the loop decided to look for further peers; used by the loop only.</summary>
        private bool _isLookupDue;
        /// <summary>The number of peers being asked for their blocks.</summary>
        private int _questions;
        /// <summary>The number of those peers that are introduced and never answered.</summary>
        private int _unprovenQuestions;
        /// <summary>The number of blocks being read from the store, stored or written to the destination.</summary>
        private int _keeping;
        /// <summary>Whether a lookup of further peers is running.</summary>
        private bool _isLookingUp;
        /// <summary>When the last lookup ended, or null to look up at once.</summary>
        private TimeSpan? _lastLookup;
        /// <summary>When the last block was finished.</summary>
        private TimeSpan _lastProgress;
        /// <summary>Until when to send nothing.</summary>
        private TimeSpan _pausedUntil;
        /// <summary>The last failure of a peer, which explains a stalled download.</summary>
        private Exception? _lastPeerFailure;
        /// <summary>The failure of the store or the destination that ends the download.</summary>
        private Exception? _fatalFailure;
        /// <summary>Whether the download ended, so that late answers are discarded.</summary>
        private bool _isOver;

        /// <summary>Prepares a download.</summary>
        /// <param name="link">The way to the swarm.</param>
        /// <param name="progress">What the download has achieved so far, which it keeps up to date.</param>
        /// <param name="initialPeers">The schedule of the contacts with initial peers, in which the download started at time zero.</param>
        /// <param name="cancellationToken">The operation lifetime, already linked to the node lifetime.</param>
        internal SwarmDownload(SwarmLink link, DownloadProgress progress, InitialPeers initialPeers, CancellationToken cancellationToken)
        {
            _link = link;
            _context = link.Blocks.Context;
            _content = progress.Content;
            _destination = progress.Destination;
            _answered = progress.Answered;
            _scheduler = new SwarmScheduler(_destination.CopyWritten(), _context.Options, link.Blocks.PacketLossRate);
            _initialPeers = initialPeers;
            _isMissing = _scheduler.IsMissing;
            _cancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _token = _cancellation.Token;
        }

        /// <summary>Uses the blocks the content store already holds.</summary>
        /// <param name="self">This node.</param>
        /// <param name="held">The stored blocks.</param>
        internal void AddLocal(DHTPeer self, Bitfield held)
        {
            lock (_gate)
            {
                _scheduler.AddLocal(self, held);
                if (held.IsComplete)
                {
                    // The store most likely has everything, so looking for peers can wait until it turns out not to.
                    _lastLookup = TimeSpan.Zero;
                    _initialPeers.Postpone(TimeSpan.Zero);
                }
            }
        }

        /// <summary>
        /// Uses the peers found while searching for the manifest, together with the answers they gave or still owe, and whatever the
        /// search is still waiting for.
        /// </summary>
        /// <param name="search">The search that returned the manifest and whose owner disposes it after the download.</param>
        internal void AddPeers(ManifestSearch search)
        {
            var answers = new List<(SwarmPeer Peer, Task<HaveAnswer> Answer)>();
            _search = search;
            lock (_gate)
            {
                _isLookingUp = !search.IsLookupTaken;
                _lastLookup = TimeSpan.Zero;
                foreach (var peer in search.Peers)
                {
                    var added = _scheduler.Add(peer);
                    if (added != null && search.Answers.TryGetValue(peer.NodeId, out var answer))
                    {
                        BeginQuestionLocked(added);
                        answers.Add((added, answer));
                    }
                }
            }
            foreach (var (peer, answer) in answers)
            {
                _link.Detached.Track(AwaitAnswerAsync(peer, HaveMode.BlocksAndPeers, answer));
            }
            foreach (var contact in search.Contacts)
            {
                _link.Detached.Track(AwaitContactAsync(contact.Key, contact.Value));
            }
            if (!search.IsLookupTaken)
            {
                _link.Detached.Track(AwaitLookupAsync(search.Lookup));
            }
        }

        /// <summary>Downloads until every block is written to the destination.</summary>
        /// <returns>Completion after the last block was written; nothing uses the destination any more, even after a failure.</returns>
        /// <exception cref="IOException">No peer supplied a missing block in time, or the store or destination failed.</exception>
        /// <exception cref="OperationCanceledException">The download was cancelled.</exception>
        internal async Task RunAsync()
        {
            _content.ReportPeers(this);
            using var timer = new Timer(ignored => Wake(), null, Timeout.Infinite, Timeout.Infinite);
            try
            {
                while (Schedule(timer))
                {
                    StartDueWork();
                    await _wake.WaitAsync(_token).ConfigureAwait(false);
                }
                await _destination.CompleteAsync().ConfigureAwait(false);
            }
            finally
            {
                _content.ReportPeers(null);
                await EndAsync().ConfigureAwait(false);
            }
        }

        /// <summary>Releases the lifetime of the ended download.</summary>
        public void Dispose()
        {
            _cancellation.Dispose();
        }

        /// <summary>Decides what to start now and arms the timer for the next time something is due.</summary>
        /// <param name="timer">The timer that wakes the loop.</param>
        /// <returns>Whether the download goes on; false once every block is written.</returns>
        /// <exception cref="IOException">No peer supplied a missing block in time, or the store or destination failed.</exception>
        private bool Schedule(Timer timer)
        {
            _dueLeases.Clear();
            _dueQuestions.Clear();
            _dueContacts.Clear();
            lock (_gate)
            {
                if (_fatalFailure != null)
                {
                    ExceptionDispatchInfo.Capture(_fatalFailure).Throw();
                }
                if (_scheduler.MissingCount == 0 && _keeping == 0)
                {
                    return false;
                }
                var now = _clock.Elapsed;
                if (_keeping == 0 && now - _lastProgress >= _context.Options.DownloadStallTimeout)
                {
                    throw new IOException("No peer supplied a missing block in time.", _lastPeerFailure);
                }
                if (now >= _pausedUntil)
                {
                    CollectLeasesLocked();
                    CollectQuestionsLocked(now, peer => peer.Blocks != null && !peer.IsComplete);
                    CollectQuestionsLocked(now, peer => peer.Blocks == null);
                    CollectQuestionsLocked(now, peer => peer.IsComplete);
                }
                _isLookupDue = !_isLookingUp && now >= NextLookupLocked();
                _isLookingUp |= _isLookupDue;
                _initialPeers.TakeDue(now, SearchIntervalLocked(), _isMissing, _dueContacts);
                var wait = NextDeadlineLocked(now) - now;
                timer.Change(Math.Max(1, (long)Math.Ceiling(wait.TotalMilliseconds)), Timeout.Infinite);
                return true;
            }
        }

        /// <summary>Leases as many blocks as the limits allow.</summary>
        /// <remarks>The caller must hold the lock.</remarks>
        private void CollectLeasesLocked()
        {
            while (true)
            {
                var lease = _scheduler.TryLease();
                if (lease == null)
                {
                    return;
                }
                if (lease.Value.Peer.IsLocal)
                {
                    _keeping++;
                }
                _dueLeases.Add(lease.Value);
            }
        }

        /// <summary>Selects peers to ask for their blocks and, less often, for other peers of the swarm.</summary>
        /// <param name="now">The time of the download.</param>
        /// <param name="isSelected">Selects the peers to consider, so that the more important questions come first.</param>
        /// <remarks>The caller must hold the lock.</remarks>
        private void CollectQuestionsLocked(TimeSpan now, Predicate<SwarmPeer> isSelected)
        {
            foreach (var peer in _scheduler.Peers)
            {
                if (_content.IsWithdrawn)
                {
                    // Asking for other peers would claim that this node still takes part in the swarm.
                    peer.NextExchange = TimeSpan.MaxValue;
                }
                if (isSelected(peer) && now >= peer.NextContact && CanAskLocked(peer))
                {
                    BeginQuestionLocked(peer);
                    _dueQuestions.Add((peer, now >= peer.NextExchange ? HaveMode.BlocksAndPeers : HaveMode.Blocks));
                }
            }
        }

        /// <summary>Checks whether a peer can be asked as soon as it is due.</summary>
        /// <param name="peer">The peer.</param>
        /// <returns>Whether it is a remote peer that is not being asked and there is room for another question to it.</returns>
        /// <remarks>The caller must hold the lock.</remarks>
        private bool CanAskLocked(SwarmPeer peer)
        {
            var hasRoom = _questions < MaxQuestions && (!peer.IsUnproven || _unprovenQuestions < MaxUnprovenQuestions);
            return hasRoom && !peer.IsLocal && !peer.IsBeingAsked;
        }

        /// <summary>Counts a question to a peer as in flight.</summary>
        /// <param name="peer">The peer.</param>
        /// <remarks>The caller must hold the lock.</remarks>
        private void BeginQuestionLocked(SwarmPeer peer)
        {
            peer.IsBeingAsked = true;
            _questions++;
            if (peer.IsUnproven)
            {
                _unprovenQuestions++;
            }
        }

        /// <summary>Counts a question to a peer as answered or failed, before its outcome is recorded.</summary>
        /// <param name="peer">The peer.</param>
        /// <remarks>The caller must hold the lock.</remarks>
        private void EndQuestionLocked(SwarmPeer peer)
        {
            peer.IsBeingAsked = false;
            _questions--;
            if (peer.IsUnproven)
            {
                _unprovenQuestions--;
            }
        }

        /// <summary>Finds the next time at which the loop has something to do even if nothing changes.</summary>
        /// <param name="now">The time of the download.</param>
        /// <returns>The time of the download.</returns>
        /// <remarks>The caller must hold the lock.</remarks>
        private TimeSpan NextDeadlineLocked(TimeSpan now)
        {
            // While a block is being stored or written, it is this node that holds the download up.
            var deadline = (_keeping == 0 ? _lastProgress : now) + _context.Options.DownloadStallTimeout;
            if (!_isLookingUp)
            {
                deadline = Earlier(deadline, NextLookupLocked());
            }
            deadline = Earlier(deadline, _initialPeers.NextDue(SearchIntervalLocked(), _isMissing));
            if (now < _pausedUntil)
            {
                return Earlier(deadline, _pausedUntil);
            }
            foreach (var peer in _scheduler.Peers)
            {
                if (CanAskLocked(peer))
                {
                    deadline = Earlier(deadline, peer.NextContact);
                }
            }
            return deadline;
        }

        /// <summary>Finds the time of the next lookup.</summary>
        /// <returns>The time of the download.</returns>
        /// <remarks>The caller must hold the lock.</remarks>
        private TimeSpan NextLookupLocked()
        {
            return _lastLookup == null ? TimeSpan.Zero : _lastLookup.Value + SearchIntervalLocked();
        }

        /// <summary>
        /// Finds the time between two lookups and between two contacts with an initial peer, which is shorter while no remote peer
        /// is left; an introduced one that never answered does not count.
        /// </summary>
        /// <returns>The time between the end of one attempt and the start of the next one.</returns>
        /// <remarks>The caller must hold the lock.</remarks>
        private TimeSpan SearchIntervalLocked()
        {
            var interval = _context.Options.PeerRefreshInterval;
            foreach (var peer in _scheduler.Peers)
            {
                if (!peer.IsLocal && !peer.IsUnproven)
                {
                    return interval;
                }
            }
            return Earlier(interval, _context.Options.HaveRefreshInterval);
        }

        /// <summary>Selects the earlier of two times or the shorter of two durations.</summary>
        /// <param name="first">One time.</param>
        /// <param name="second">Another time.</param>
        /// <returns>The smaller value.</returns>
        private static TimeSpan Earlier(TimeSpan first, TimeSpan second)
        {
            return first < second ? first : second;
        }

        /// <summary>Starts what the loop decided on, outside the lock because sending seals the requests.</summary>
        private void StartDueWork()
        {
            foreach (var lease in _dueLeases)
            {
                _link.Detached.Track(TransferAsync(lease));
            }
            foreach (var (peer, mode) in _dueQuestions)
            {
                var answer = _link.Swarm.AskAsync(peer.Peer, new HaveRequest(mode, _content.Manifest.InfoHash));
                _link.Detached.Track(AwaitAnswerAsync(peer, mode, answer));
            }
            foreach (var initial in _dueContacts)
            {
                _link.Detached.Track(AwaitContactAsync(initial, _link.Swarm.ContactAsync(initial)));
            }
            if (_isLookupDue)
            {
                _link.Detached.Track(AwaitLookupAsync(_link.Discovery.LookupAsync(FindMode.Peers, _content.Manifest.InfoHash, _token)));
            }
        }

        /// <summary>Requests one block, then stores it and writes it to the destination unless another peer was faster.</summary>
        /// <param name="lease">The block and its peer.</param>
        /// <returns>Completion after the outcome was recorded; never faults.</returns>
        private async Task TransferAsync(BlockLease lease)
        {
            var lifetime = lease.Peer.IsLocal ? _token : _context.Lifetime;
            ReceivedBlock block;
            try
            {
                block = await _link.Blocks.ReceiveBlockAsync(_content.Manifest, lease.Peer.Peer, lease.Index, lifetime).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                RecordFailedTransfer(lease, exception, lifetime);
                return;
            }
            using (block)
            {
                if (!BeginKeeping(lease))
                {
                    return;
                }
                try
                {
                    if (!block.IsStored)
                    {
                        await _link.Blocks.KeepBlockAsync(_content, lease.Index, block.Bytes, block.Proof, _token).ConfigureAwait(false);
                    }
                    await _destination.WriteAsync(lease.Index, block.Bytes, _token).ConfigureAwait(false);
                    EndKeeping(null);
                }
                catch (Exception exception)
                {
                    EndKeeping(exception);
                }
            }
        }

        /// <summary>Records that a verified block arrived.</summary>
        /// <param name="lease">The block and its peer.</param>
        /// <returns>Whether to keep the block; false when it arrived twice or too late.</returns>
        private bool BeginKeeping(BlockLease lease)
        {
            lock (_gate)
            {
                var isKept = _scheduler.Finish(lease) && !_isOver;
                if (isKept && !lease.Peer.IsLocal)
                {
                    _keeping++;
                }
                else if (!isKept && lease.Peer.IsLocal)
                {
                    _keeping--;
                }
                WakeLocked();
                return isKept;
            }
        }

        /// <summary>Records that a block was stored and written, or that this failed and the download with it.</summary>
        /// <param name="failure">The failure of the store or the destination, or null.</param>
        private void EndKeeping(Exception? failure)
        {
            lock (_gate)
            {
                _keeping--;
                _lastProgress = _clock.Elapsed;
                _fatalFailure ??= failure;
                WakeLocked();
            }
        }

        /// <summary>Records that a peer did not deliver a block and draws the consequences for the peer.</summary>
        /// <param name="lease">The block and its peer.</param>
        /// <param name="failure">The failure.</param>
        /// <param name="lifetime">The lifetime of the request.</param>
        private void RecordFailedTransfer(BlockLease lease, Exception failure, CancellationToken lifetime)
        {
            var isExpected = PeerExchange.IsPeerFailure(failure) || lifetime.IsCancellationRequested;
            var hasDeparted = false;
            lock (_gate)
            {
                if (lease.Peer.IsLocal)
                {
                    _keeping--;
                }
                if (!isExpected)
                {
                    _fatalFailure ??= failure;
                }
                if (lease.Peer.IsLocal || failure is RequestRejectedException)
                {
                    _scheduler.Refuse(lease);
                    lease.Peer.NextQuestion = _clock.Elapsed + _context.Options.HaveRefreshInterval;
                }
                else
                {
                    _scheduler.Return(lease);
                    // An unexpected failure ends the download, but says nothing about the peer.
                    hasDeparted = RecordPeerFailureLocked(lease.Peer, failure) && isExpected;
                }
                _lastPeerFailure = failure;
                WakeLocked();
            }
            if (hasDeparted)
            {
                _link.Swarm.ReportDeparture(_content.Manifest.InfoHash, lease.Peer.NodeId);
            }
            LogPeerFailure(failure);
        }

        /// <summary>Waits for a peer to tell which blocks it has and, if asked for them, which other peers it knows.</summary>
        /// <param name="peer">The peer.</param>
        /// <param name="mode">What the peer was asked for.</param>
        /// <param name="answer">The answer, which never faults.</param>
        /// <returns>Completion after the answer was recorded; never faults.</returns>
        private async Task AwaitAnswerAsync(SwarmPeer peer, HaveMode mode, Task<HaveAnswer> answer)
        {
            var outcome = await answer.ConfigureAwait(false);
            var hasDeparted = false;
            lock (_gate)
            {
                EndQuestionLocked(peer);
                if (outcome.Response != null)
                {
                    RecordAnswerLocked(peer, mode, outcome);
                }
                else
                {
                    hasDeparted = RecordFailedQuestionLocked(peer, outcome.Failure!);
                }
                WakeLocked();
            }
            if (hasDeparted)
            {
                _link.Swarm.ReportDeparture(_content.Manifest.InfoHash, peer.NodeId);
            }
            if (outcome.Failure != null)
            {
                LogPeerFailure(outcome.Failure);
            }
            else if (mode == HaveMode.BlocksAndPeers)
            {
                ApplyChanges(outcome.Response!.Value.Changes, peer.NodeId);
            }
        }

        /// <summary>Records the blocks a peer has, where it answered and when to ask it again.</summary>
        /// <param name="peer">The peer.</param>
        /// <param name="mode">What the peer was asked for.</param>
        /// <param name="answer">The authenticated answer.</param>
        /// <remarks>The caller must hold the lock.</remarks>
        private void RecordAnswerLocked(SwarmPeer peer, HaveMode mode, HaveAnswer answer)
        {
            var now = _clock.Elapsed;
            _scheduler.SetBlocks(peer, answer.Response!.Value.Blocks);
            // The peer may have been banned since it was asked.
            var takesPart = _scheduler.Find(peer.NodeId) == peer;
            if (takesPart && answer.Endpoint != null)
            {
                _answered.Record(peer.NodeId, answer.Endpoint);
            }
            peer.NextQuestion = now + _context.Options.HaveRefreshInterval;
            if (mode == HaveMode.BlocksAndPeers)
            {
                peer.NextExchange = now + _context.Options.PeerRefreshInterval;
            }
        }

        /// <summary>
        /// Draws the consequences of a question that a peer did not answer. A complete peer was only asked for other peers and may
        /// be busy sending blocks, so it stays unless it sent false data.
        /// </summary>
        /// <param name="peer">The peer.</param>
        /// <param name="failure">The failure.</param>
        /// <returns>Whether the peer takes no further part, so that this node should stop naming it.</returns>
        /// <remarks>The caller must hold the lock.</remarks>
        private bool RecordFailedQuestionLocked(SwarmPeer peer, Exception failure)
        {
            var isSpared = peer.IsComplete && !(failure is InvalidDataException) && !OutgoingLimitException.Explains(failure);
            if (isSpared)
            {
                peer.NextExchange = _clock.Elapsed + _context.Options.PeerRefreshInterval;
                return false;
            }
            _lastPeerFailure = failure;
            return RecordPeerFailureLocked(peer, failure);
        }

        /// <summary>
        /// Adds peers that another peer of the swarm named, and takes back its earlier introductions of those that departed. They
        /// only serve this download: the routing table and the swarm index take in nodes that this node met itself.
        /// </summary>
        /// <param name="changes">The claims of the other peer.</param>
        /// <param name="introducerId">The node identifier of the other peer.</param>
        private void ApplyChanges(SwarmChanges changes, string introducerId)
        {
            var candidates = new List<DHTPeer>();
            lock (_gate)
            {
                foreach (var nodeId in changes.Departed)
                {
                    _scheduler.Retract(nodeId, introducerId);
                }
                foreach (var peer in changes.Present)
                {
                    _scheduler.AddIntroducer(peer.NodeId, introducerId);
                    if (peer.NodeId != _context.NodeId && _scheduler.CanIntroduce(peer))
                    {
                        candidates.Add(peer);
                    }
                }
            }
            // Evaluating the work of an unknown identity is expensive, so it comes after the other checks and outside the lock.
            candidates.RemoveAll(peer => !_context.HasRequiredWork(peer.Contact));
            if (candidates.Count == 0)
            {
                return;
            }
            lock (_gate)
            {
                foreach (var peer in candidates)
                {
                    _scheduler.Introduce(peer, introducerId);
                }
                WakeLocked();
            }
        }

        /// <summary>
        /// Bans a peer that sent false data and drops one that no direct or punched path reaches or that does not serve the
        /// content. A request this node had no exchange for says nothing about the peer and only delays further requests.
        /// </summary>
        /// <param name="peer">The peer.</param>
        /// <param name="failure">The failure of a request to it.</param>
        /// <returns>Whether the peer was banned or dropped.</returns>
        /// <remarks>The caller must hold the lock.</remarks>
        private bool RecordPeerFailureLocked(SwarmPeer peer, Exception failure)
        {
            if (OutgoingLimitException.Explains(failure))
            {
                _pausedUntil = _clock.Elapsed + OwnLimitPause;
                return false;
            }
            if (failure is InvalidDataException)
            {
                _scheduler.Ban(peer);
                _answered.Remove(peer.Peer);
            }
            else
            {
                _scheduler.Drop(peer);
            }
            return true;
        }

        /// <summary>Logs why a peer did not deliver what it was asked for.</summary>
        /// <param name="failure">The failure.</param>
        private void LogPeerFailure(Exception failure)
        {
            if (failure is InvalidDataException)
            {
                _context.Log(LogLevel.Warning, "A download received false data: ", failure);
            }
            else
            {
                _context.Log(LogLevel.Debug, "A download request failed: ", failure);
            }
        }

        /// <summary>Waits for a lookup of further peers of the swarm.</summary>
        /// <param name="lookup">The lookup.</param>
        /// <returns>Completion after the peers were added; never faults.</returns>
        private async Task AwaitLookupAsync(Task<LookupResult> lookup)
        {
            IReadOnlyList<DHTPeer> found = Array.Empty<DHTPeer>();
            Exception? failure = null;
            try
            {
                var result = await lookup.ConfigureAwait(false);
                found = result.Peers;
            }
            catch (Exception exception)
            {
                failure = exception;
            }
            lock (_gate)
            {
                _isLookingUp = false;
                _lastLookup = _clock.Elapsed;
                if (failure != null && !_token.IsCancellationRequested)
                {
                    _fatalFailure ??= failure;
                }
                foreach (var peer in found)
                {
                    _scheduler.Add(peer);
                }
                WakeLocked();
            }
        }

        /// <summary>Waits for an initial peer to answer, and then lets it take part like a peer that a lookup returned.</summary>
        /// <param name="initial">The endpoint of the initial peer.</param>
        /// <param name="contact">The peer, or null if nobody answers there; never faults.</param>
        /// <returns>Completion after the outcome was recorded; never faults.</returns>
        private async Task AwaitContactAsync(InitialPeer initial, Task<DHTPeer?> contact)
        {
            var peer = await contact.ConfigureAwait(false);
            lock (_gate)
            {
                _initialPeers.Record(initial, peer?.NodeId, _clock.Elapsed);
                if (peer != null)
                {
                    _scheduler.Add(peer);
                }
                WakeLocked();
            }
        }

        /// <inheritdoc />
        public void PeerVisited(DHTPeer peer)
        {
            lock (_gate)
            {
                if (_scheduler.Add(peer, SwarmScheduler.MaxPeersWithVisitors) != null)
                {
                    WakeLocked();
                }
            }
        }

        /// <inheritdoc />
        public void PeerLeft(string nodeId)
        {
            lock (_gate)
            {
                var peer = _scheduler.Find(nodeId);
                if (peer != null)
                {
                    _scheduler.Drop(peer);
                    WakeLocked();
                }
            }
        }

        /// <summary>Discards all answers from now on and waits until nothing uses the store or the destination any more.</summary>
        /// <returns>Completion after the local work ended.</returns>
        private async Task EndAsync()
        {
            lock (_gate)
            {
                _isOver = true;
            }
            _cancellation.Cancel();
            _search?.StopLookup();
            while (true)
            {
                lock (_gate)
                {
                    if (_keeping == 0 && !_isLookingUp)
                    {
                        return;
                    }
                }
                await _wake.WaitAsync().ConfigureAwait(false);
            }
        }

        /// <summary>Wakes the loop.</summary>
        private void Wake()
        {
            lock (_gate)
            {
                WakeLocked();
            }
        }

        /// <summary>Wakes the loop.</summary>
        /// <remarks>The caller must hold the lock.</remarks>
        private void WakeLocked()
        {
            if (_wake.CurrentCount == 0)
            {
                _wake.Release();
            }
        }
    }
}
