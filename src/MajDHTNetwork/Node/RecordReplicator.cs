using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Replicates signed records to the nodes nearest their keys and file hashes within the outgoing exchange budget.</summary>
    internal sealed class RecordReplicator
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The signed records, provider claims and local content trees.</summary>
        private readonly ContentIndex _index;
        /// <summary>The bootstrap and iterative lookups.</summary>
        private readonly PeerDiscovery _discovery;
        /// <summary>The authenticated requests to peers.</summary>
        private readonly RequestClient _requests;
        /// <summary>
        /// Bounds the record replications in flight to <see cref="MaxConcurrentReplications"/>, so many publications, imports
        /// and maintenance announcements at once stay within the outgoing exchange budget of
        /// <see cref="DHTNodeOptions.MaxConcurrentRequests"/> instead of failing requests and evicting routing contacts, and
        /// lets maintenance reannouncements yield their share of it to publications.
        /// </summary>
        private readonly ReplicationGate _replications;
        /// <summary>
        /// Gets how long no publication may have waited for or held a replication slot before a maintenance reannouncement
        /// takes one. It bridges the moments in which a bulk publisher reads and registers its next file, so a reannouncement
        /// does not slip into such a gap and make the next publication wait for a whole replication.
        /// </summary>
        private static TimeSpan PublicationQuietPeriod { get; } = TimeSpan.FromSeconds(1);
        /// <summary>Gets the outgoing requests one lookup issues at once: every path at full parallelism.</summary>
        private int LookupFootprint => _context.Options.DisjointLookupPaths * _context.Options.LookupParallelism;
        /// <summary>
        /// Gets whether the two lookups of a replication run at once, which they only do when both fit into the outgoing
        /// exchange budget together, so a replication never bursts beyond what one lookup already needs.
        /// </summary>
        private bool ConcurrentReplicationLookups => 2 * LookupFootprint <= _context.Options.MaxConcurrentRequests;
        /// <summary>
        /// Gets the outgoing requests one replication issues at once, which is also the parallelism of its store requests: both
        /// lookups when they run at once, otherwise one.
        /// </summary>
        private int ReplicationFootprint => ConcurrentReplicationLookups ? 2 * LookupFootprint : LookupFootprint;
        /// <summary>
        /// Gets how many replications fit into the outgoing exchange budget at once, at least one; it also bounds the records
        /// that maintenance reannounces at once.
        /// </summary>
        internal int MaxConcurrentReplications => Math.Max(1, _context.Options.MaxConcurrentRequests / ReplicationFootprint);
        /// <summary>Gets the replication slots, so tests can hold a slot the way a publication in progress does.</summary>
        internal ReplicationGate Replications => _replications;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="index">The signed records, provider claims and local content trees.</param>
        /// <param name="discovery">The bootstrap and iterative lookups.</param>
        /// <param name="requests">The authenticated requests to peers.</param>
        internal RecordReplicator(PeerLink link, ContentIndex index, PeerDiscovery discovery, RequestClient requests)
        {
            _context = link.Context;
            _contact = link.Contact;
            _index = index;
            _discovery = discovery;
            _requests = requests;
            _replications = new ReplicationGate(MaxConcurrentReplications, PublicationQuietPeriod);
        }

        /// <summary>Enforces the local content-provider capability.</summary>
        /// <exception cref="InvalidOperationException">Content providing is disabled.</exception>
        internal void RequireProvider()
        {
            if ((_context.Options.Capabilities & DHTCapabilities.Provide) == 0)
            {
                throw new InvalidOperationException("Content-providing capability is required for publication.");
            }
        }

        /// <summary>Replicates a signed publication near both its key and complete-file hash.</summary>
        /// <param name="record">The unexpired publication.</param>
        /// <param name="publication">
        /// Whether a caller waits for the announcement, so maintenance reannouncements yield to it; false for a reannouncement.
        /// </param>
        /// <param name="cancellationToken">Cancels lookup and replication.</param>
        /// <returns>The number of remote replicas accepting the record.</returns>
        internal async Task<int> AnnounceRecordAsync(DHTRecord record, bool publication, CancellationToken cancellationToken)
        {
            RequireProvider();
            _index.CacheRecord(record, new DHTPeer(_contact.LocalContact, Array.Empty<DHTEndpoint>()));
            var accepted = await ReplicateAsync(record, record.Key.RoutingId, record.FileHash, publication, cancellationToken).ConfigureAwait(false);
            if (accepted == 0)
            {
                _context.Log(LogLevel.Warning, "Publication is available locally; no remote replica accepted the announcement.");
            }
            return accepted;
        }

        /// <summary>Replicates a withdrawal near its key and, when known, near the withdrawn file hash.</summary>
        /// <param name="withdrawal">The signed withdrawal.</param>
        /// <param name="fileHash">The file hash of the withdrawn publication, whose nearby nodes also cached it, or null.</param>
        /// <param name="publication">
        /// Whether a caller waits for the announcement, so maintenance reannouncements yield to it; false for a reannouncement.
        /// </param>
        /// <param name="cancellationToken">Cancels lookup and replication.</param>
        /// <returns>The number of remote replicas accepting the withdrawal.</returns>
        /// <exception cref="OperationCanceledException">Replication was cancelled.</exception>
        internal Task<int> AnnounceWithdrawalAsync(DHTRecord withdrawal, string? fileHash, bool publication, CancellationToken cancellationToken)
        {
            return ReplicateAsync(withdrawal, withdrawal.Key.RoutingId, fileHash, publication, cancellationToken);
        }

        /// <summary>
        /// Stores a signed record on the nodes nearest one or two routing identifiers. The lookups run at once and the store
        /// requests run in parallel, while the whole replication occupies one of the <see cref="MaxConcurrentReplications"/>
        /// slots, so the outgoing exchange budget is never exceeded by many replications at once.
        /// </summary>
        /// <param name="record">The signed publication or withdrawal.</param>
        /// <param name="routingId">The routing identifier of the record's key.</param>
        /// <param name="secondaryId">A file hash whose nearby nodes also index the record, or null.</param>
        /// <param name="publication">
        /// Whether a caller waits for the replication, which makes maintenance reannouncements yield to it until it ends;
        /// false for a reannouncement.
        /// </param>
        /// <param name="cancellationToken">Cancels waiting for a slot, lookup and replication.</param>
        /// <returns>The number of remote nodes accepting the record.</returns>
        /// <exception cref="OperationCanceledException">Replication was cancelled.</exception>
        private async Task<int> ReplicateAsync(DHTRecord record, string routingId, string? secondaryId, bool publication,
            CancellationToken cancellationToken)
        {
            await _replications.EnterAsync(publication, cancellationToken).ConfigureAwait(false);
            try
            {
                var lookups = new List<Task<LookupResult>> { _discovery.LookupAsync(0, routingId, cancellationToken) };
                if (secondaryId != null)
                {
                    if (!ConcurrentReplicationLookups)
                    {
                        await lookups[0].ConfigureAwait(false);
                    }
                    lookups.Add(_discovery.LookupAsync(0, secondaryId, cancellationToken));
                }
                var peers = new Dictionary<string, DHTPeer>(StringComparer.Ordinal);
                foreach (var result in await Task.WhenAll(lookups).ConfigureAwait(false))
                {
                    foreach (var peer in result.Peers)
                    {
                        peers[peer.NodeId] = peer;
                    }
                }
                using var body = new Wire();
                StoreMessage.WriteRequest(body, record);
                var request = body.WrittenMemory;
                var accepted = 0;
                await BoundedParallel.ForEachAsync(new List<DHTPeer>(peers.Values), Math.Min(ReplicationFootprint, _context.Options.MaxConcurrentRequests), async peer =>
                {
                    if (await StoreAsync(peer, record, request, cancellationToken).ConfigureAwait(false))
                    {
                        Interlocked.Increment(ref accepted);
                    }
                }).ConfigureAwait(false);
                if (accepted > 0)
                {
                    _index.RecordAnnouncement(record);
                }
                return accepted;
            }
            finally
            {
                _replications.Exit(publication);
            }
        }

        /// <summary>Asks one node to store a signed record, treating a peer failure as a declined replica.</summary>
        /// <param name="peer">The node.</param>
        /// <param name="record">The record, used to describe a failure.</param>
        /// <param name="request">The encoded store request, shared read-only by every replica of one replication.</param>
        /// <param name="cancellationToken">Cancels the request.</param>
        /// <returns>Whether the node accepted the record.</returns>
        /// <exception cref="OperationCanceledException">Replication was cancelled.</exception>
        private async Task<bool> StoreAsync(DHTPeer peer, DHTRecord record, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
        {
            try
            {
                using var acceptance = await _requests.RequestAsync(peer, Operation.Store, request, cancellationToken, RequestRouting.DirectOnly).ConfigureAwait(false);
                return true;
            }
            catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
            {
                cancellationToken.ThrowIfCancellationRequested();
                _context.Log(LogLevel.Debug, record.IsWithdrawn ? "Withdrawal replication failed: " : "Replica announcement failed: ", exception);
                return false;
            }
        }
    }
}
