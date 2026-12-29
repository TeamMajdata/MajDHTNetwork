using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Asks the peers of a swarm for the manifest and the blocks they serve.</summary>
    internal sealed class SwarmClient
    {
        /// <summary>The maximum peers one operation asks for a manifest or their blocks at once.</summary>
        internal const int MaxQuestions = 8;
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The content this node serves.</summary>
        private readonly LocalContentTable _contents;
        /// <summary>The bootstrap and iterative lookups.</summary>
        private readonly PeerDiscovery _discovery;
        /// <summary>The authenticated requests to peers.</summary>
        private readonly RequestClient _requests;
        /// <summary>The peers this node recently exchanged Have messages with.</summary>
        private readonly RecentSwarmPeers _recent;
        /// <summary>The requests that may outlive the operation that sent them.</summary>
        private readonly DetachedWork _detached;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="contents">The content this node serves.</param>
        /// <param name="discovery">The bootstrap and iterative lookups.</param>
        /// <param name="requests">The authenticated requests to peers.</param>
        /// <param name="recent">The peers this node recently exchanged Have messages with.</param>
        /// <param name="detached">The requests that may outlive the operation that sent them.</param>
        internal SwarmClient(NodeContext context, LocalContentTable contents, PeerDiscovery discovery, RequestClient requests,
            RecentSwarmPeers recent, DetachedWork detached)
        {
            _context = context;
            _contents = contents;
            _discovery = discovery;
            _requests = requests;
            _recent = recent;
            _detached = detached;
        }

        /// <inheritdoc cref="MajDHTNode.GetManifestAsync(string, CancellationToken)" />
        internal async Task<DHTManifest?> GetManifestAsync(string infoHash, CancellationToken cancellationToken)
        {
            Crypto.ParseHash(infoHash);
            using var cancellation = _context.OperationCancellation(cancellationToken);
            var local = _contents.Find(infoHash);
            if (local != null)
            {
                return local.Manifest;
            }
            // This node offers no blocks, so nobody should be told about it.
            var request = new HaveRequest(HaveMode.Blocks, infoHash);
            var nobody = new InitialPeers(Array.Empty<InitialPeer>(), _context.Options.ContactParallelism);
            await using var search = StartSearch(request, nobody, cancellation.Token);
            await FindManifestAsync(search, cancellation.Token).ConfigureAwait(false);
            return search.Manifest;
        }

        /// <summary>Starts to search a swarm for a manifest.</summary>
        /// <param name="request">The question for the peers, whose infohash authenticates the manifest.</param>
        /// <param name="initialPeers">The schedule of the contacts with initial peers.</param>
        /// <param name="cancellationToken">Cancels the lookup.</param>
        /// <returns>The search, whose lookup is running.</returns>
        internal ManifestSearch StartSearch(HaveRequest request, InitialPeers initialPeers, CancellationToken cancellationToken)
        {
            return new ManifestSearch(request, token => _discovery.LookupAsync(FindMode.Peers, request.InfoHash, token), initialPeers, cancellationToken);
        }

        /// <summary>
        /// Contacts the initial peers and asks several peers at once for the manifest, those the lookup returns as well as those
        /// that answered such a contact, until the first authentic one arrives or nobody is left.
        /// </summary>
        /// <param name="search">The search, which receives the manifest and keeps the work that is still running.</param>
        /// <param name="cancellationToken">Cancels waiting.</param>
        /// <returns>Completion after a peer returned the manifest or none can.</returns>
        /// <exception cref="OperationCanceledException">Waiting was cancelled.</exception>
        internal async Task FindManifestAsync(ManifestSearch search, CancellationToken cancellationToken)
        {
            var due = new List<InitialPeer>();
            var cancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var registration = cancellationToken.Register(() => cancelled.TrySetCanceled(cancellationToken));
            while (search.Manifest == null)
            {
                due.Clear();
                // Each endpoint is contacted once; the download repeats this if necessary.
                search.InitialPeers.TakeDue(TimeSpan.Zero, TimeSpan.MaxValue, nodeId => false, due);
                foreach (var initial in due)
                {
                    search.Contacts.Add(initial, ContactAsync(initial));
                }
                while (search.NextPeer(MaxQuestions) is DHTPeer peer)
                {
                    search.AddQuestion(peer, AskAsync(peer, search.Request));
                }
                var pending = search.PendingWork();
                if (pending.Count == 0)
                {
                    return;
                }
                pending.Add(cancelled.Task);
                var completed = await Task.WhenAny(pending).ConfigureAwait(false);
                await completed.ConfigureAwait(false);
                search.TakeResults();
            }
        }

        /// <summary>
        /// Learns who listens at an endpoint a download was told about, for as long as the node runs, because cancelling the
        /// request would close a session that other requests share.
        /// </summary>
        /// <param name="initial">The endpoint.</param>
        /// <returns>The peer at the endpoint that answered, or null when nobody did; never faults.</returns>
        internal Task<DHTPeer?> ContactAsync(InitialPeer initial)
        {
            var contact = TryContactAsync(initial);
            _detached.Track(contact);
            return contact;
        }

        /// <summary>
        /// Asks one peer which blocks it serves, for as long as the node runs, because cancelling the request would close a
        /// session that other requests share.
        /// </summary>
        /// <param name="peer">The peer.</param>
        /// <param name="request">The question.</param>
        /// <returns>The answer or the failure of the peer; never faults.</returns>
        internal Task<HaveAnswer> AskAsync(DHTPeer peer, HaveRequest request)
        {
            var question = TryHaveAsync(peer, request);
            _detached.Track(question);
            return question;
        }

        /// <summary>Asks one peer which blocks of content it serves, and remembers it as a peer of the swarm if it answers.</summary>
        /// <param name="peer">The peer.</param>
        /// <param name="request">The question.</param>
        /// <param name="cancellationToken">The request lifetime.</param>
        /// <returns>The authenticated manifest, the blocks the peer claims to serve and its claims about other peers.</returns>
        /// <exception cref="System.IO.IOException">The peer is unreachable or does not serve the content.</exception>
        /// <exception cref="System.IO.InvalidDataException">The answer is malformed or describes other content.</exception>
        internal async Task<HaveResponse> HaveAsync(DHTPeer peer, HaveRequest request, CancellationToken cancellationToken)
        {
            var answer = await RequestHaveAsync(peer, request, cancellationToken).ConfigureAwait(false);
            return answer.Response!.Value;
        }

        /// <summary>Asks one peer which blocks of content it serves, and remembers it as a peer of the swarm if it answers.</summary>
        /// <param name="peer">The peer.</param>
        /// <param name="request">The question.</param>
        /// <param name="cancellationToken">The request lifetime.</param>
        /// <returns>The authenticated answer, never a failure.</returns>
        /// <exception cref="System.IO.IOException">The peer is unreachable or does not serve the content.</exception>
        /// <exception cref="System.IO.InvalidDataException">The answer is malformed or describes other content.</exception>
        private async Task<HaveAnswer> RequestHaveAsync(DHTPeer peer, HaveRequest request, CancellationToken cancellationToken)
        {
            using var body = new Wire();
            HaveMessage.WriteRequest(body, request.Mode, request.InfoHash);
            using var response = await _requests.RequestAsync(peer, Operation.Have, body.WrittenMemory, cancellationToken).ConfigureAwait(false);
            using var reader = new Wire(response.Body.Bytes);
            var answer = HaveMessage.ReadResponse(reader, request.InfoHash);
            _recent.Record(request.InfoHash, response.ProvenPeer(), response.Address);
            return new HaveAnswer(answer, response.Observed);
        }

        /// <summary>Stops naming a peer that failed a download, and tells others that it departed.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="nodeId">The node identifier of the peer.</param>
        internal void ReportDeparture(string infoHash, string nodeId)
        {
            _recent.Depart(infoHash, nodeId);
        }

        /// <summary>Learns who listens at an endpoint a download was told about.</summary>
        /// <param name="initial">The endpoint.</param>
        /// <returns>The peer, or null when nobody answered.</returns>
        private async Task<DHTPeer?> TryContactAsync(InitialPeer initial)
        {
            try
            {
                var peer = await _discovery.GreetAsync(initial, _context.Lifetime).ConfigureAwait(false);
                _detached.Track(_discovery.RegisterInBackgroundAsync(peer));
                return peer;
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Debug, "An initial peer of a download did not answer: ", exception);
                return null;
            }
        }

        /// <summary>Asks one peer which blocks it serves and reports its failure as a result.</summary>
        /// <param name="peer">The peer.</param>
        /// <param name="request">The question.</param>
        /// <returns>The answer or the failure.</returns>
        private async Task<HaveAnswer> TryHaveAsync(DHTPeer peer, HaveRequest request)
        {
            try
            {
                return await RequestHaveAsync(peer, request, _context.Lifetime).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Debug, "A swarm peer did not tell which blocks it has: ", exception);
                return new HaveAnswer(exception);
            }
        }
    }
}
