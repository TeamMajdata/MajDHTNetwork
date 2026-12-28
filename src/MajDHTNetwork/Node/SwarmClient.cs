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
        /// <summary>The maximum peers asked for a manifest at once.</summary>
        private const int MaxManifestRequests = 8;
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The content this node serves.</summary>
        private readonly LocalContentTable _contents;
        /// <summary>The bootstrap and iterative lookups.</summary>
        private readonly PeerDiscovery _discovery;
        /// <summary>The authenticated requests to peers.</summary>
        private readonly RequestClient _requests;
        /// <summary>The manifest requests that were overtaken by a faster peer and still wait for their answers.</summary>
        private readonly List<Task> _overtaken = new List<Task>();

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="contents">The content this node serves.</param>
        /// <param name="discovery">The bootstrap and iterative lookups.</param>
        /// <param name="requests">The authenticated requests to peers.</param>
        internal SwarmClient(NodeContext context, LocalContentTable contents, PeerDiscovery discovery, RequestClient requests)
        {
            _context = context;
            _contents = contents;
            _discovery = discovery;
            _requests = requests;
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
            return await GetManifestAsync(infoHash, swarm.Peers, cancellation.Token).ConfigureAwait(false);
        }

        /// <summary>Asks several peers at once for a manifest and takes the first authentic one.</summary>
        /// <param name="infoHash">The infohash, which authenticates the manifest.</param>
        /// <param name="peers">The peers to ask, in order.</param>
        /// <param name="cancellationToken">Cancels waiting for an answer.</param>
        /// <returns>The manifest, or null when no peer returned it.</returns>
        /// <exception cref="OperationCanceledException">Waiting was cancelled.</exception>
        internal async Task<DHTManifest?> GetManifestAsync(string infoHash, IReadOnlyList<DHTPeer> peers, CancellationToken cancellationToken)
        {
            var pending = new List<Task<HaveResponse?>>();
            var next = 0;
            var cancelled = new TaskCompletionSource<HaveResponse?>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var registration = cancellationToken.Register(() => cancelled.TrySetCanceled(cancellationToken));
            try
            {
                while (true)
                {
                    while (next < peers.Count && pending.Count < MaxManifestRequests)
                    {
                        // Cancelling a request closes its session, so an overtaken request keeps the node lifetime instead.
                        pending.Add(TryHaveAsync(peers[next++], infoHash, _context.Lifetime));
                    }
                    if (pending.Count == 0)
                    {
                        return null;
                    }
                    var answered = await Task.WhenAny(new List<Task<HaveResponse?>>(pending) { cancelled.Task }).ConfigureAwait(false);
                    var answer = await answered.ConfigureAwait(false);
                    pending.Remove(answered);
                    if (answer != null)
                    {
                        return answer.Value.Manifest;
                    }
                }
            }
            finally
            {
                lock (_context.Gate)
                {
                    _overtaken.RemoveAll(request => request.IsCompleted);
                    _overtaken.AddRange(pending);
                }
            }
        }

        /// <summary>Asks one peer which blocks of content it serves.</summary>
        /// <param name="peer">The peer.</param>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="cancellationToken">The request lifetime.</param>
        /// <returns>The authenticated manifest and the blocks the peer claims to serve.</returns>
        /// <exception cref="System.IO.IOException">The peer is unreachable or does not serve the content.</exception>
        /// <exception cref="System.IO.InvalidDataException">The answer is malformed or describes other content.</exception>
        internal async Task<HaveResponse> HaveAsync(DHTPeer peer, string infoHash, CancellationToken cancellationToken)
        {
            using var body = new Wire();
            HaveMessage.WriteRequest(body, infoHash);
            using var response = await _requests.RequestAsync(peer, Operation.Have, body.WrittenMemory, cancellationToken).ConfigureAwait(false);
            using var reader = new Wire(response.Bytes);
            return HaveMessage.ReadResponse(reader, infoHash);
        }

        /// <summary>Lists the overtaken requests for shutdown draining.</summary>
        /// <returns>A snapshot of the retained tasks.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal List<Task> WorkLocked()
        {
            return new List<Task>(_overtaken);
        }

        /// <summary>Asks one peer which blocks it serves, treating its failure as no answer.</summary>
        /// <param name="peer">The peer.</param>
        /// <param name="infoHash">The infohash.</param>
        /// <param name="cancellationToken">The request lifetime.</param>
        /// <returns>The answer, or null when the peer failed or the lifetime ended.</returns>
        private async Task<HaveResponse?> TryHaveAsync(DHTPeer peer, string infoHash, CancellationToken cancellationToken)
        {
            try
            {
                return await HaveAsync(peer, infoHash, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (PeerExchange.IsPeerFailure(exception) || cancellationToken.IsCancellationRequested)
            {
                _context.Log(LogLevel.Debug, "Swarm peer returned no manifest: ", exception);
                return null;
            }
        }
    }
}
