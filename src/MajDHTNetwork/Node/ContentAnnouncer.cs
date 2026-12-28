using Microsoft.Extensions.Logging;
using System;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Announces served content to the nodes nearest its infohash within the outgoing exchange budget.</summary>
    internal sealed class ContentAnnouncer
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The content this node serves.</summary>
        private readonly LocalContentTable _contents;
        /// <summary>The bootstrap and iterative lookups.</summary>
        private readonly PeerDiscovery _discovery;
        /// <summary>The authenticated requests to peers.</summary>
        private readonly RequestClient _requests;
        /// <summary>
        /// Bounds the announcements in flight to <see cref="MaxConcurrentAnnouncements"/>, so many publications, imports and
        /// maintenance reannouncements at once stay within the outgoing exchange budget of
        /// <see cref="DHTNodeOptions.MaxConcurrentRequests"/> instead of failing requests, and lets maintenance
        /// reannouncements yield their share of it to publications.
        /// </summary>
        private readonly AnnouncementGate _announcements;
        /// <summary>
        /// Gets how long no publication may have waited for or held a slot before a maintenance reannouncement takes one. It
        /// bridges the moments in which a bulk publisher reads and registers its next file, so a reannouncement does not slip
        /// into such a gap and make the next publication wait.
        /// </summary>
        private static TimeSpan PublicationQuietPeriod { get; } = TimeSpan.FromSeconds(1);
        /// <summary>
        /// Gets the outgoing requests one announcement issues at once: those of a lookup with every path at full parallelism,
        /// and then as many Announce requests.
        /// </summary>
        private int Footprint => _context.Options.DisjointLookupPaths * _context.Options.LookupParallelism;
        /// <summary>Gets how many announcements fit into the outgoing exchange budget at once, at least one.</summary>
        internal int MaxConcurrentAnnouncements => Math.Max(1, _context.Options.MaxConcurrentRequests / Footprint);
        /// <summary>Gets the announcement slots, so tests can hold a slot the way a publication in progress does.</summary>
        internal AnnouncementGate Announcements => _announcements;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="contents">The content this node serves.</param>
        /// <param name="discovery">The bootstrap and iterative lookups.</param>
        /// <param name="requests">The authenticated requests to peers.</param>
        internal ContentAnnouncer(NodeContext context, LocalContentTable contents, PeerDiscovery discovery, RequestClient requests)
        {
            _context = context;
            _contents = contents;
            _discovery = discovery;
            _requests = requests;
            _announcements = new AnnouncementGate(MaxConcurrentAnnouncements, PublicationQuietPeriod);
        }

        /// <summary>
        /// Finds the nodes nearest an infohash and announces this node to them in parallel, while the whole announcement
        /// occupies one of the <see cref="MaxConcurrentAnnouncements"/> slots.
        /// </summary>
        /// <param name="infoHash">The infohash of content this node serves.</param>
        /// <param name="publication">
        /// Whether a caller waits for the announcement, so maintenance reannouncements yield to it; false for a reannouncement.
        /// </param>
        /// <param name="cancellationToken">Cancels waiting for a slot, lookup and announcement.</param>
        /// <returns>The number of remote nodes that listed this node.</returns>
        /// <exception cref="OperationCanceledException">The announcement was cancelled.</exception>
        internal async Task<int> AnnounceAsync(string infoHash, bool publication, CancellationToken cancellationToken)
        {
            await _announcements.EnterAsync(publication, cancellationToken).ConfigureAwait(false);
            try
            {
                var nearest = await _discovery.LookupAsync(FindMode.Nodes, infoHash, cancellationToken).ConfigureAwait(false);
                using var body = new Wire();
                AnnounceMessage.WriteRequest(body, infoHash);
                var request = body.WrittenMemory;
                var accepted = 0;
                await BoundedParallel.ForEachAsync(nearest.Nodes, Math.Min(Footprint, _context.Options.MaxConcurrentRequests), async node =>
                {
                    if (await TryAnnounceAsync(node, request, cancellationToken).ConfigureAwait(false))
                    {
                        Interlocked.Increment(ref accepted);
                    }
                }).ConfigureAwait(false);
                if (accepted > 0)
                {
                    _contents.MarkAnnounced(infoHash);
                }
                else
                {
                    _context.Log(LogLevel.Warning, "Content is available locally; no remote node accepted the announcement.");
                }
                return accepted;
            }
            finally
            {
                _announcements.Exit(publication);
            }
        }

        /// <summary>Announces to one node, treating its failure as a refusal.</summary>
        /// <param name="node">The node.</param>
        /// <param name="request">The encoded request, shared read-only by every request of one announcement.</param>
        /// <param name="cancellationToken">Cancels the request.</param>
        /// <returns>Whether the node listed this node.</returns>
        /// <exception cref="OperationCanceledException">The announcement was cancelled.</exception>
        private async Task<bool> TryAnnounceAsync(DHTPeer node, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
        {
            try
            {
                using var acceptance = await _requests.RequestAsync(node, Operation.Announce, request, cancellationToken, RequestRouting.DirectOnly)
                    .ConfigureAwait(false);
                return true;
            }
            catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
            {
                cancellationToken.ThrowIfCancellationRequested();
                _context.Log(LogLevel.Debug, "Announcement was not accepted: ", exception);
                return false;
            }
        }
    }
}
