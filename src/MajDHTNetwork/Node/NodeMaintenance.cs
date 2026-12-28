using Microsoft.Extensions.Logging;
using System;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Periodically renews the local contact, prunes the index, checks connectivity and starts reannouncements.</summary>
    internal sealed class NodeMaintenance
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The signed records, provider claims and local content trees.</summary>
        private readonly ContentIndex _index;
        /// <summary>The bootstrap and iterative lookups.</summary>
        private readonly PeerDiscovery _discovery;
        /// <summary>The renewal of local announcements.</summary>
        private readonly RecordReannouncer _reannouncer;
        /// <summary>The dial-back checks of this node's public reachability.</summary>
        private readonly ReachabilityChecker _reachability;
        /// <summary>The maintenance loop task.</summary>
        private Task _maintenance = Task.CompletedTask;
        /// <summary>
        /// The reannouncement pass that the maintenance loop started last; only that loop reads or replaces it, and it starts
        /// no other pass while this one runs.
        /// </summary>
        private Task _reannouncement = Task.CompletedTask;
        /// <summary>Gets the maintenance loop, which completes after node shutdown.</summary>
        internal Task Work => _maintenance;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="contact">The signed local contact and the evidence it is built from.</param>
        /// <param name="index">The signed records, provider claims and local content trees.</param>
        /// <param name="discovery">The bootstrap and iterative lookups.</param>
        /// <param name="reannouncer">The renewal of local announcements.</param>
        /// <param name="reachability">The dial-back checks of this node's public reachability.</param>
        internal NodeMaintenance(NodeContext context, LocalContactState contact, ContentIndex index, PeerDiscovery discovery,
            RecordReannouncer reannouncer, ReachabilityChecker reachability)
        {
            _context = context;
            _contact = contact;
            _index = index;
            _discovery = discovery;
            _reannouncer = reannouncer;
            _reachability = reachability;
        }

        /// <summary>Starts the maintenance loop.</summary>
        /// <remarks>The caller starts the node and calls this once.</remarks>
        internal void Start()
        {
            _maintenance = MaintainAsync();
        }

        /// <summary>
        /// Refreshes contact leases, retries bootstrap while isolated, schedules reachability checks and starts reannouncing
        /// locally available content on a cancellable interval.
        /// </summary>
        /// <returns>Completion when the node stops and the last reannouncement pass has ended.</returns>
        private async Task MaintainAsync()
        {
            try
            {
                while (!_context.Lifetime.IsCancellationRequested)
                {
                    await Task.Delay(_context.Options.MaintenanceInterval, _context.Lifetime).ConfigureAwait(false);
                    bool checkReachability;
                    lock (_context.Gate)
                    {
                        _contact.RefreshLocalContactLocked();
                        _index.PruneLocked();
                        checkReachability = _reachability.IsCheckDueLocked();
                    }
                    if (_context.Options.BootstrapEndpoints.Count != 0 && _discovery.IsIsolated())
                    {
                        await _discovery.BootstrapInBackgroundAsync().ConfigureAwait(false);
                    }
                    if (checkReachability)
                    {
                        _reachability.TriggerReachabilityCheck();
                    }
                    await _discovery.LookupAsync(0, _context.NodeId, _context.Lifetime).ConfigureAwait(false);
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
                await _reannouncement.ConfigureAwait(false);
            }
        }
    }
}
