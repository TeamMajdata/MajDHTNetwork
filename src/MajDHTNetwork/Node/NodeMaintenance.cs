using Microsoft.Extensions.Logging;
using System;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Periodically renews the local contact, prunes the swarm index, restores connectivity and starts bucket refreshes and
    /// reannouncements.
    /// </summary>
    internal sealed class NodeMaintenance
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed local contact.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The peers this node knows for each infohash.</summary>
        private readonly SwarmRecords _swarms;
        /// <summary>The bootstrap and iterative lookups.</summary>
        private readonly PeerDiscovery _discovery;
        /// <summary>The lookups in distance buckets without recent ones.</summary>
        private readonly BucketRefresher _refresher;
        /// <summary>The renewal of local announcements.</summary>
        private readonly ContentReannouncer _reannouncer;
        /// <summary>The registrations with Traversal nodes.</summary>
        private readonly AssistantClient _assistants;
        /// <summary>The maintenance loop task.</summary>
        private Task _maintenance = Task.CompletedTask;
        /// <summary>
        /// The reannouncement pass that the maintenance loop started last; only that loop reads or replaces it, and it starts
        /// no other pass while this one runs.
        /// </summary>
        private Task _reannouncement = Task.CompletedTask;
        /// <summary>The bucket refresh that the maintenance loop started last, under the same rules as <see cref="_reannouncement"/>.</summary>
        private Task _refresh = Task.CompletedTask;
        /// <summary>Gets the maintenance loop, which completes after node shutdown.</summary>
        internal Task Work => _maintenance;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="contact">The signed local contact.</param>
        /// <param name="swarms">The peers this node knows for each infohash.</param>
        /// <param name="discovery">The bootstrap and iterative lookups.</param>
        /// <param name="refresher">The lookups in distance buckets without recent ones.</param>
        /// <param name="reannouncer">The renewal of local announcements.</param>
        /// <param name="assistants">The registrations with Traversal nodes.</param>
        internal NodeMaintenance(NodeContext context, LocalContactState contact, SwarmRecords swarms, PeerDiscovery discovery,
            BucketRefresher refresher, ContentReannouncer reannouncer, AssistantClient assistants)
        {
            _context = context;
            _contact = contact;
            _swarms = swarms;
            _discovery = discovery;
            _refresher = refresher;
            _reannouncer = reannouncer;
            _assistants = assistants;
        }

        /// <summary>Starts the maintenance loop.</summary>
        /// <remarks>The caller starts the node and calls this once.</remarks>
        internal void Start()
        {
            _maintenance = MaintainAsync();
        }

        /// <summary>
        /// Refreshes contact leases, retries bootstrap while isolated, replaces lapsed Traversal nodes and starts refreshing
        /// distance buckets and reannouncing locally available content on a cancellable interval.
        /// </summary>
        /// <returns>Completion when the node stops and the last refresh and reannouncement passes have ended.</returns>
        private async Task MaintainAsync()
        {
            try
            {
                while (!_context.Lifetime.IsCancellationRequested)
                {
                    await Task.Delay(_context.Options.MaintenanceInterval, _context.Lifetime).ConfigureAwait(false);
                    lock (_context.Gate)
                    {
                        _contact.RefreshLocalContactLocked();
                        _swarms.PruneLocked();
                    }
                    if (_context.Options.BootstrapEndpoints.Count != 0 && _discovery.IsIsolated())
                    {
                        await _discovery.BootstrapInBackgroundAsync().ConfigureAwait(false);
                    }
                    await _discovery.LookupAsync(FindMode.Nodes, _context.NodeId, _context.Lifetime).ConfigureAwait(false);
                    await _assistants.ReplaceLapsedSessionsAsync(_context.Lifetime).ConfigureAwait(false);
                    // Silent nodes can make a refresh slow, so it does not hold up this loop either.
                    if (_refresh.IsCompleted)
                    {
                        _refresh = _refresher.RefreshInBackgroundAsync();
                    }
                    // A pass can yield to publications for a long time, so it runs apart from this loop, which keeps renewing
                    // the contact and pruning on time; the next pass starts at the first interval after it ended.
                    if (_reannouncement.IsCompleted)
                    {
                        _reannouncement = _reannouncer.ReannounceInBackgroundAsync();
                    }
                }
            }
            catch (OperationCanceledException) when (_context.Lifetime.IsCancellationRequested)
            {
            }
            catch (Exception exception)
            {
                if (!_context.Lifetime.IsCancellationRequested)
                {
                    _context.Log(LogLevel.Error, "Maintenance stopped: ", exception);
                }
            }
            finally
            {
                await _refresh.ConfigureAwait(false);
                await _reannouncement.ConfigureAwait(false);
            }
        }
    }
}
