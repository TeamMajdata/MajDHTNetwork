using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;

#nullable enable

namespace MajDHTNetwork
{
    public sealed partial class MajDHTNode
    {
        /// <summary>Joins the network through every configured bootstrap endpoint, then discovers neighbors.</summary>
        /// <param name="cancellationToken">Cancels joining and initial discovery.</param>
        /// <returns>The number of bootstrap endpoints that answered.</returns>
        /// <remarks>
        /// Each endpoint first returns its signed contact through an unencrypted, signed Hello exchange. The library cannot
        /// authenticate which identity should answer at an endpoint, so configure endpoints only from trusted sources.
        /// </remarks>
        /// <exception cref="InvalidOperationException">The node is not running or no bootstrap endpoint is configured.</exception>
        /// <exception cref="IOException">No configured bootstrap endpoint answered.</exception>
        /// <exception cref="OperationCanceledException">Joining was cancelled.</exception>
        public Task<int> BootstrapAsync(CancellationToken cancellationToken = default)
        {
            return _discovery.BootstrapAsync(cancellationToken);
        }

        /// <summary>
        /// Adds the node listening at an address and port, for example one a user typed or the application learned through
        /// its own channel: sends a signed Hello request through the transport to try first and, when that fails, through
        /// the other transport at the same port, admits the authenticated responder to the routing table, registers with it
        /// when it is a Traversal node or Forwarder and NAT traversal is enabled, and then discovers this node's neighbors through it.
        /// </summary>
        /// <param name="endpoint">The unicast address and port the node listens on.</param>
        /// <param name="preferredTransport">
        /// The transport to try first, or null for <see cref="DHTNodeOptions.PreferredTransport"/>; the other transport is
        /// tried at the same port when the first one does not answer.
        /// </param>
        /// <param name="cancellationToken">Cancels the exchange and the neighbor discovery.</param>
        /// <returns>The authenticated contact of the node that answered, at the endpoint that answered.</returns>
        /// <remarks>
        /// An endpoint does not identify a node: whoever answers at it becomes a contact, exactly as with a bootstrap
        /// endpoint, so add endpoints from trusted sources only. The node that answered is also returned, so the application
        /// can check or remember its identity.
        /// </remarks>
        /// <exception cref="ArgumentException">The endpoint is null, not unicast or has a zero port, or the transport is invalid.</exception>
        /// <exception cref="InvalidOperationException">The node is not running.</exception>
        /// <exception cref="IOException">The endpoint did not answer through either transport.</exception>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        public Task<DHTPeer> AddPeerAsync(IPEndPoint endpoint, DHTTransport? preferredTransport = null, CancellationToken cancellationToken = default)
        {
            return _discovery.AddPeerAsync(endpoint, preferredTransport, cancellationToken);
        }

        /// <inheritdoc cref="PeerDiscovery.JoinAsync" />
        internal Task JoinAsync(DHTPeer bootstrap, CancellationToken cancellationToken = default)
        {
            return _discovery.JoinAsync(bootstrap, cancellationToken);
        }

        /// <summary>Finds reachable nodes nearest a SHA-256 routing identifier.</summary>
        /// <param name="routingId">The lowercase SHA-256 target identifier.</param>
        /// <param name="cancellationToken">Cancels the iterative lookup.</param>
        /// <returns>The nearest discovered peers, each at the endpoints observed for it.</returns>
        /// <exception cref="ArgumentException">The routing identifier is invalid.</exception>
        /// <exception cref="OperationCanceledException">The lookup was cancelled.</exception>
        public Task<IReadOnlyList<DHTPeer>> FindNodesAsync(string routingId, CancellationToken cancellationToken = default)
        {
            return _discovery.FindNodesAsync(routingId, cancellationToken);
        }

        /// <summary>Resolves the highest observed unexpired publisher-signed record for a trusted key.</summary>
        /// <param name="key">The owner-scoped lookup key obtained through a trusted application channel.</param>
        /// <param name="cancellationToken">Cancels lookup.</param>
        /// <returns>The authenticated record, or null when no reachable node has it.</returns>
        /// <exception cref="ArgumentException">The key is uninitialized.</exception>
        /// <exception cref="OperationCanceledException">Lookup was cancelled.</exception>
        public Task<DHTRecord?> ResolveAsync(DHTKey key, CancellationToken cancellationToken = default)
        {
            return _discovery.ResolveAsync(key, cancellationToken);
        }

        /// <summary>Discovers content providers independently of the alias used to publish the file.</summary>
        /// <param name="fileHash">The SHA-256 digest of the complete file.</param>
        /// <param name="cancellationToken">Cancels provider lookup.</param>
        /// <returns>Peers advertising content-providing capability, each at the endpoints observed for it.</returns>
        /// <exception cref="ArgumentException">The hash is invalid.</exception>
        /// <exception cref="OperationCanceledException">Lookup was cancelled.</exception>
        public Task<IReadOnlyList<DHTPeer>> FindProvidersAsync(string fileHash, CancellationToken cancellationToken = default)
        {
            return _discovery.FindProvidersAsync(fileHash, cancellationToken);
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
                    if (_context.Options.BootstrapEndpoints.Count != 0 && _peers.RoutedPeers(NodeId, 1).Count == 0)
                    {
                        await _discovery.BootstrapInBackgroundAsync().ConfigureAwait(false);
                    }
                    if (checkReachability)
                    {
                        _reachability.TriggerReachabilityCheck();
                    }
                    await _discovery.LookupAsync(0, NodeId, _context.Lifetime).ConfigureAwait(false);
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

        /// <inheritdoc cref="ContentIndex.LocalRecordsToReannounce" />
        internal List<(DHTRecord Record, long Deadline)> LocalRecordsToReannounce(bool scheduled)
        {
            return _index.LocalRecordsToReannounce(scheduled);
        }

        /// <inheritdoc cref="RecordReannouncer.ReannounceLocalRecordsAsync" />
        internal Task ReannounceLocalRecordsAsync(bool scheduled, CancellationToken cancellationToken)
        {
            return _reannouncer.ReannounceLocalRecordsAsync(scheduled, cancellationToken);
        }
    }
}
