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
            var swarm = await _discovery.LookupAsync(FindMode.Peers, infoHash, cancellation.Token).ConfigureAwait(false);
            // This node offers no blocks, so nobody should be told about it.
            var request = new HaveRequest(HaveMode.Blocks, infoHash);
            var search = await FindManifestAsync(request, swarm.Peers, cancellation.Token).ConfigureAwait(false);
            return search.Manifest;
        }

        /// <summary>Asks several peers at once for a manifest and takes the first authentic one.</summary>
        /// <param name="request">The question, whose infohash authenticates the manifest.</param>
        /// <param name="peers">The peers to ask, in order.</param>
        /// <param name="cancellationToken">Cancels waiting for an answer.</param>
        /// <returns>The search with the manifest, if a peer returned it, and the answers given or still owed by the peers.</returns>
        /// <exception cref="OperationCanceledException">Waiting was cancelled.</exception>
        internal async Task<ManifestSearch> FindManifestAsync(HaveRequest request, IReadOnlyList<DHTPeer> peers, CancellationToken cancellationToken)
        {
            var search = new ManifestSearch(peers);
            var pending = new List<Task<HaveAnswer>>();
            var next = 0;
            var cancelled = new TaskCompletionSource<HaveAnswer>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var registration = cancellationToken.Register(() => cancelled.TrySetCanceled(cancellationToken));
            while (search.Manifest == null)
            {
                while (next < peers.Count && pending.Count < MaxQuestions)
                {
                    var peer = peers[next++];
                    var question = AskAsync(peer, request);
                    search.Answers[peer.NodeId] = question;
                    pending.Add(question);
                }
                if (pending.Count == 0)
                {
                    break;
                }
                var answered = await Task.WhenAny(new List<Task<HaveAnswer>>(pending) { cancelled.Task }).ConfigureAwait(false);
                var answer = await answered.ConfigureAwait(false);
                pending.Remove(answered);
                search.Manifest = answer.Response?.Manifest;
            }
            return search;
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
            using var body = new Wire();
            HaveMessage.WriteRequest(body, request.Mode, request.InfoHash);
            using var response = await _requests.RequestAsync(peer, Operation.Have, body.WrittenMemory, cancellationToken).ConfigureAwait(false);
            using var reader = new Wire(response.Body.Bytes);
            var answer = HaveMessage.ReadResponse(reader, request.InfoHash);
            _recent.Record(request.InfoHash, response.ProvenPeer(), response.Address);
            return answer;
        }

        /// <summary>Stops naming a peer that failed a download, and tells others that it departed.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="nodeId">The node identifier of the peer.</param>
        internal void ReportDeparture(string infoHash, string nodeId)
        {
            _recent.Depart(infoHash, nodeId);
        }

        /// <summary>Asks one peer which blocks it serves and reports its failure as a result.</summary>
        /// <param name="peer">The peer.</param>
        /// <param name="request">The question.</param>
        /// <returns>The answer or the failure.</returns>
        private async Task<HaveAnswer> TryHaveAsync(DHTPeer peer, HaveRequest request)
        {
            try
            {
                return new HaveAnswer(await HaveAsync(peer, request, _context.Lifetime).ConfigureAwait(false));
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Debug, "A swarm peer did not tell which blocks it has: ", exception);
                return new HaveAnswer(exception);
            }
        }
    }
}
