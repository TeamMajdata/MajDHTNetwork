using Microsoft.Extensions.Logging;
using System;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Renews the announcements of local records periodically and after the local contact changed.</summary>
    internal sealed class RecordReannouncer
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed records, provider claims and local content trees.</summary>
        private readonly ContentIndex _index;
        /// <summary>The replication of signed records to the nodes nearest their keys.</summary>
        private readonly RecordReplicator _replicator;
        /// <summary>The pending announcement of a changed local contact.</summary>
        private Task _contactAnnouncement = Task.CompletedTask;
        /// <summary>Gets the delay that coalesces several contact changes into one announcement.</summary>
        private static TimeSpan ContactAnnouncementDelay { get; } = TimeSpan.FromSeconds(5);
        /// <summary>Gets the pending or last announcement of a changed local contact.</summary>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal Task ContactAnnouncementLocked => _contactAnnouncement;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="index">The signed records, provider claims and local content trees.</param>
        /// <param name="replicator">The replication of signed records to the nodes nearest their keys.</param>
        internal RecordReannouncer(NodeContext context, ContentIndex index, RecordReplicator replicator)
        {
            _context = context;
            _index = index;
            _replicator = replicator;
        }

        /// <summary>Schedules an announcement of the changed local contact unless one is already pending.</summary>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void ScheduleContactAnnouncementLocked()
        {
            if (_contactAnnouncement.IsCompleted && !_context.Lifetime.IsCancellationRequested)
            {
                _contactAnnouncement = AnnounceContactAsync();
            }
        }

        /// <summary>Runs one scheduled reannouncement pass apart from the maintenance loop and logs its unexpected failure.</summary>
        /// <returns>Completion after the pass, also when it failed or the node stopped.</returns>
        internal async Task ReannounceInBackgroundAsync()
        {
            try
            {
                await ReannounceLocalRecordsAsync(true, _context.Lifetime).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_context.Lifetime.IsCancellationRequested)
            {
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Warning, "Maintenance reannouncement failed: ", exception);
            }
        }

        /// <summary>
        /// Reannounces the records <see cref="ContentIndex.LocalRecordsToReannounce"/> lists, as many at once as
        /// <see cref="RecordReplicator.MaxConcurrentReplications"/> allows and earliest deadline first. Each reannouncement first yields to
        /// publications until its deadline, then drops out if the wait made it unnecessary.
        /// </summary>
        /// <param name="scheduled">
        /// Whether this is a scheduled maintenance pass; false after a contact change, because every provider claim must then
        /// carry the new contact without waiting for publications.
        /// </param>
        /// <param name="cancellationToken">The node lifetime.</param>
        /// <returns>Completion after every announcement attempt.</returns>
        /// <exception cref="OperationCanceledException">The node stopped.</exception>
        internal async Task ReannounceLocalRecordsAsync(bool scheduled, CancellationToken cancellationToken)
        {
            var reannouncements = _index.LocalRecordsToReannounce(scheduled);
            if (reannouncements.Count == 0)
            {
                return;
            }
            _context.Log(LogLevel.Debug, scheduled ? "Maintenance is reannouncing local records." : "Reannouncing local records with the changed contact.");
            await BoundedParallel.ForEachAsync(reannouncements, _replicator.MaxConcurrentReplications, async reannouncement =>
            {
                try
                {
                    await _replicator.Replications.YieldToPublicationsAsync(reannouncement.Deadline, cancellationToken).ConfigureAwait(false);
                    var record = _index.PendingReannouncement(reannouncement.Record, scheduled);
                    if (record == null)
                    {
                        return;
                    }
                    if (record.IsWithdrawn)
                    {
                        await _replicator.AnnounceWithdrawalAsync(record, null, publication: false, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        await _replicator.AnnounceRecordAsync(record, publication: false, cancellationToken).ConfigureAwait(false);
                    }
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _context.Log(LogLevel.Warning, "Maintenance announcement failed: ", exception);
                }
            }).ConfigureAwait(false);
        }

        /// <summary>Announces local publications soon after the local contact changed, so provider indexes hold the new contact.</summary>
        /// <returns>Completion after the announcement.</returns>
        private async Task AnnounceContactAsync()
        {
            try
            {
                await Task.Delay(ContactAnnouncementDelay, _context.Lifetime).ConfigureAwait(false);
                await ReannounceLocalRecordsAsync(false, _context.Lifetime).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_context.Lifetime.IsCancellationRequested)
            {
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Warning, "Contact change announcement failed: ", exception);
            }
        }
    }
}
