using Microsoft.Extensions.Logging;
using System;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Looks up random targets in the distance buckets that had no lookup for a while, so that an idle node keeps knowing
    /// nodes at every distance and not only near itself.
    /// </summary>
    internal sealed class BucketRefresher
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The bootstrap and iterative lookups.</summary>
        private readonly PeerDiscovery _discovery;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="discovery">The bootstrap and iterative lookups.</param>
        internal BucketRefresher(NodeContext context, PeerDirectory peers, PeerDiscovery discovery)
        {
            _context = context;
            _peers = peers;
            _discovery = discovery;
        }

        /// <summary>Refreshes the due buckets without failing the maintenance that started it.</summary>
        /// <returns>Completion after the pass or once the node stops; never faults.</returns>
        internal async Task RefreshInBackgroundAsync()
        {
            await Task.Yield();
            try
            {
                await RefreshAsync(_context.Lifetime).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_context.Lifetime.IsCancellationRequested)
            {
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Warning, "Routing bucket refresh failed: ", exception);
            }
        }

        /// <summary>Looks up one random target in every due bucket, one after another to leave exchanges to other work.</summary>
        /// <param name="cancellationToken">The node lifetime.</param>
        /// <returns>Completion after the last lookup.</returns>
        /// <exception cref="OperationCanceledException">The node stopped.</exception>
        private async Task RefreshAsync(CancellationToken cancellationToken)
        {
            var nearest = _peers.RoutedPeers(_context.NodeId, _context.Options.BucketSize);
            var targets = _discovery.Buckets.DueTargets(nearest, _context.Uptime);
            if (targets.Count == 0)
            {
                return;
            }
            _context.Log(LogLevel.Debug, "Maintenance is refreshing routing buckets without recent lookups.");
            foreach (var target in targets)
            {
                await _discovery.LookupAsync(FindMode.Nodes, target, cancellationToken).ConfigureAwait(false);
            }
        }
    }
}
