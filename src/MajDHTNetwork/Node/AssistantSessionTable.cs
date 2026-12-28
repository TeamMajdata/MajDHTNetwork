using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds the bounded sessions this node keeps with Traversal nodes.</summary>
    internal sealed class AssistantSessionTable
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The Traversal nodes this node stays registered with, keyed by their identifier.</summary>
        private readonly Dictionary<string, AssistantSession> _traversalNodes = new Dictionary<string, AssistantSession>();
        /// <summary>The replaced sessions whose polling is still ending.</summary>
        private readonly List<AssistantSession> _retired = new List<AssistantSession>();

        /// <summary>Creates a table without sessions.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        internal AssistantSessionTable(NodeContext context)
        {
            _context = context;
        }

        /// <summary>Checks whether this node may still register with another Traversal node.</summary>
        /// <returns>Whether NAT traversal is enabled and the Traversal node limit is not reached.</returns>
        internal bool HasTraversalRoom()
        {
            lock (_context.Gate)
            {
                return _context.Options.EnableNatTraversal && _traversalNodes.Count < _context.Options.MaxTraversalNodes;
            }
        }

        /// <summary>
        /// Checks whether a session with a Traversal node must be opened: an existing live session only takes the newer contact,
        /// while a finished one is discarded and the table must have room for a new one.
        /// </summary>
        /// <param name="assistant">The Traversal node.</param>
        /// <returns>Whether the caller should open a new session.</returns>
        /// <exception cref="IOException">The Traversal node limit was reached.</exception>
        internal bool ReserveTraversal(DHTPeer assistant)
        {
            lock (_context.Gate)
            {
                if (_traversalNodes.TryGetValue(assistant.NodeId, out var existing))
                {
                    if (assistant.Sequence >= existing.Peer.Sequence)
                    {
                        existing.Peer = assistant;
                    }
                    if (!existing.Work.IsCompleted)
                    {
                        return false;
                    }
                    _traversalNodes.Remove(assistant.NodeId);
                }
                if (_traversalNodes.Count >= _context.Options.MaxTraversalNodes)
                {
                    throw new IOException("The Traversal node limit was reached.");
                }
                return true;
            }
        }

        /// <summary>Adds a session with a Traversal node whose first registration succeeded.</summary>
        /// <param name="assistant">The Traversal node with its freshly authenticated contact.</param>
        /// <returns>The new session, whose work the caller starts, or null when a session with the node already exists.</returns>
        /// <exception cref="IOException">The Traversal node limit was reached.</exception>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal AssistantSession? AddTraversalLocked(DHTPeer assistant)
        {
            if (_traversalNodes.ContainsKey(assistant.NodeId))
            {
                return null;
            }
            if (_traversalNodes.Count >= _context.Options.MaxTraversalNodes)
            {
                throw new IOException("The Traversal node limit was reached.");
            }
            var session = new AssistantSession(assistant);
            _traversalNodes.Add(assistant.NodeId, session);
            return session;
        }

        /// <summary>Lists every session.</summary>
        /// <returns>A snapshot of the sessions.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal List<AssistantSession> SessionsLocked()
        {
            return new List<AssistantSession>(_traversalNodes.Values);
        }

        /// <summary>Finds the session with a Traversal node.</summary>
        /// <param name="nodeId">The node identifier.</param>
        /// <returns>The session, or null when this node keeps none with that node.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal AssistantSession? FindLocked(string nodeId)
        {
            return _traversalNodes.TryGetValue(nodeId, out var session) ? session : null;
        }

        /// <summary>Lists the Traversal nodes that hold a live registration of this node.</summary>
        /// <returns>A snapshot of the Traversal nodes at the endpoints this node reached them at.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal List<DHTTraversalNode> TraversalNodesLocked()
        {
            var traversalNodes = new List<DHTTraversalNode>();
            foreach (var session in _traversalNodes.Values)
            {
                var isLive = session.IsLiveAt(DateTimeOffset.UtcNow, _context.Options.NatRegistrationLifetime);
                var named = isLive ? DHTTraversalNode.FromPeer(session.Peer) : null;
                if (named != null)
                {
                    traversalNodes.Add(named);
                }
            }
            return traversalNodes;
        }

        /// <summary>
        /// Counts the live sessions this node lacks and frees the places of lapsed ones for replacements, so that Traversal
        /// nodes which left the network do not occupy the table for good.
        /// </summary>
        /// <param name="wanted">The number of live sessions to keep; the Traversal node limit still applies.</param>
        /// <returns>The number of sessions to open, or zero when enough are live or NAT traversal is disabled.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal int PrepareReplacementsLocked(int wanted)
        {
            _retired.RemoveAll(session => session.Work.IsCompleted);
            if (!_context.Options.EnableNatTraversal)
            {
                return 0;
            }
            var lapsed = new List<string>();
            foreach (var entry in _traversalNodes)
            {
                if (!entry.Value.IsLiveAt(DateTimeOffset.UtcNow, _context.Options.NatRegistrationLifetime))
                {
                    lapsed.Add(entry.Key);
                }
            }
            var missing = Math.Min(wanted, _context.Options.MaxTraversalNodes) - (_traversalNodes.Count - lapsed.Count);
            foreach (var id in lapsed)
            {
                if (_traversalNodes.Count + missing <= _context.Options.MaxTraversalNodes)
                {
                    break;
                }
                var session = _traversalNodes[id];
                session.IsRetired = true;
                _retired.Add(session);
                _traversalNodes.Remove(id);
            }
            return Math.Max(0, missing);
        }

        /// <summary>Lists the polling tasks of all sessions, including replaced ones, for shutdown draining.</summary>
        /// <returns>A snapshot of the retained tasks.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal List<Task> WorkLocked()
        {
            var work = new List<Task>();
            foreach (var session in _traversalNodes.Values)
            {
                work.Add(session.Work);
            }
            foreach (var session in _retired)
            {
                work.Add(session.Work);
            }
            return work;
        }
    }
}
