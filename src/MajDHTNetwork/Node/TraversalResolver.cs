using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Turns the names of Traversal nodes into authenticated contacts.</summary>
    internal sealed class TraversalResolver
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The sessions this node keeps with Traversal nodes.</summary>
        private readonly AssistantSessionTable _sessions;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The requests for contacts of which only an endpoint is known.</summary>
        private readonly HelloClient _hello;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="sessions">The sessions this node keeps with Traversal nodes.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="hello">The requests for contacts of which only an endpoint is known.</param>
        internal TraversalResolver(NodeContext context, AssistantSessionTable sessions, PeerDirectory peers, HelloClient hello)
        {
            _context = context;
            _sessions = sessions;
            _peers = peers;
            _hello = hello;
        }

        /// <summary>
        /// Gets the contact of a named node from this node's own sessions or routing table, or asks the named endpoints for it.
        /// </summary>
        /// <param name="traversal">The named node.</param>
        /// <param name="cancellationToken">The operation lifetime.</param>
        /// <returns>The authenticated contact of exactly the named identity, at endpoints where it answered this node.</returns>
        /// <exception cref="IOException">No endpoint answered under the named identity.</exception>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        internal async Task<DHTPeer> ResolveAsync(DHTTraversalNode traversal, CancellationToken cancellationToken)
        {
            var known = FindKnown(traversal.NodeId);
            if (known != null)
            {
                return known;
            }
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_context.Options.NatTraversalTimeout);
            Exception? last = null;
            var preferred = _context.Options.PreferredTransport;
            for (var index = traversal.Endpoints.Count - 1; index >= 0; index--)
            {
                var endpoint = traversal.Endpoints[index];
                foreach (var transport in new[] { preferred, NodeContext.OtherTransport(preferred) })
                {
                    var port = endpoint.Port(transport);
                    if (port == 0)
                    {
                        continue;
                    }
                    try
                    {
                        return await _hello.HelloAtAsync(transport, new IPEndPoint(endpoint.NetworkAddress, port), traversal.NodeId, timeout.Token)
                            .ConfigureAwait(false);
                    }
                    catch (Exception exception) when (PeerExchange.IsPeerFailure(exception) || exception is OperationCanceledException)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        _context.Log(LogLevel.Debug, "A named Traversal node did not answer at one of its endpoints: ", exception);
                        last = exception;
                    }
                }
            }
            throw new IOException("The named Traversal node did not answer.", last);
        }

        /// <summary>Finds a node this node is registered with or routes to.</summary>
        /// <param name="nodeId">The node identifier.</param>
        /// <returns>The live contact at endpoints this node reached it at, or null.</returns>
        private DHTPeer? FindKnown(string nodeId)
        {
            lock (_context.Gate)
            {
                var session = _sessions.FindLocked(nodeId);
                if (session != null && session.Live && !session.Peer.IsExpired)
                {
                    return session.Peer;
                }
            }
            var routed = _peers.FindRouted(nodeId);
            return routed == null || routed.Endpoints.Count == 0 ? null : routed;
        }
    }
}
