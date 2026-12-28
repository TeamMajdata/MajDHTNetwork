using System.Collections.Generic;
using System.IO;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds the bounded sessions this node keeps with Traversal nodes and Forwarders.</summary>
    internal sealed class AssistantSessionTable
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The Traversal nodes this node stays registered with, keyed by their identifier.</summary>
        private readonly Dictionary<string, AssistantSession> _traversalNodes = new Dictionary<string, AssistantSession>();
        /// <summary>The Forwarders this node keeps forwarding sessions with, keyed by their identifier.</summary>
        private readonly Dictionary<string, AssistantSession> _forwarders = new Dictionary<string, AssistantSession>();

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

        /// <summary>Checks whether this node may still open a session with another Forwarder.</summary>
        /// <returns>Whether NAT traversal is enabled and the Forwarder limit is not reached.</returns>
        internal bool HasForwarderRoom()
        {
            lock (_context.Gate)
            {
                return _context.Options.EnableNatTraversal && _forwarders.Count < _context.Options.MaxForwarders;
            }
        }

        /// <summary>Checks whether a session with a Traversal node must be opened, refreshing the contact of a live one.</summary>
        /// <param name="assistant">The Traversal node.</param>
        /// <returns>Whether the caller should open a new session.</returns>
        /// <exception cref="IOException">The Traversal node limit was reached.</exception>
        internal bool ReserveTraversal(DHTPeer assistant)
        {
            return Reserve(_traversalNodes, assistant, _context.Options.MaxTraversalNodes);
        }

        /// <summary>Checks whether a session with a Forwarder must be opened, refreshing the contact of a live one.</summary>
        /// <param name="assistant">The Forwarder.</param>
        /// <returns>Whether the caller should open a new session.</returns>
        /// <exception cref="IOException">The Forwarder limit was reached.</exception>
        internal bool ReserveForwarder(DHTPeer assistant)
        {
            return Reserve(_forwarders, assistant, _context.Options.MaxForwarders);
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

        /// <summary>Adds a session with a Forwarder whose first registration succeeded.</summary>
        /// <param name="assistant">The Forwarder with its freshly authenticated contact.</param>
        /// <returns>The new session, whose work the caller starts, or null when a session with the node already exists.</returns>
        /// <exception cref="IOException">The Forwarder limit was reached.</exception>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal AssistantSession? AddForwarderLocked(DHTPeer assistant)
        {
            if (_forwarders.ContainsKey(assistant.NodeId))
            {
                return null;
            }
            if (_forwarders.Count >= _context.Options.MaxForwarders)
            {
                throw new IOException("The Forwarder limit was reached.");
            }
            var session = new AssistantSession(assistant);
            _forwarders.Add(assistant.NodeId, session);
            return session;
        }

        /// <summary>Lists every session.</summary>
        /// <returns>A snapshot with the sessions of Forwarders first.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal List<AssistantSession> SessionsLocked()
        {
            var sessions = new List<AssistantSession>(_forwarders.Count + _traversalNodes.Count);
            sessions.AddRange(_forwarders.Values);
            sessions.AddRange(_traversalNodes.Values);
            return sessions;
        }

        /// <summary>Lists the Traversal nodes this node is registered with.</summary>
        /// <returns>A snapshot of the Traversal nodes with their latest contacts.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal List<DHTPeer> TraversalNodesLocked()
        {
            var traversalNodes = new List<DHTPeer>();
            foreach (var session in _traversalNodes.Values)
            {
                traversalNodes.Add(session.Peer);
            }
            return traversalNodes;
        }

        /// <summary>Gets the identifiers of the Traversal nodes this node is registered with.</summary>
        /// <returns>A live view that must be consumed before the lock is released.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal IEnumerable<string> TraversalNodeIdsLocked()
        {
            return _traversalNodes.Keys;
        }

        /// <summary>
        /// Checks whether a session with an assistant must be opened: an existing live session only takes the newer contact, while
        /// a finished one is discarded and the registry must have room for a new one.
        /// </summary>
        /// <param name="sessions">The sessions of one assistant role.</param>
        /// <param name="assistant">The assisting peer.</param>
        /// <param name="limit">The maximum sessions of that role.</param>
        /// <returns>Whether the caller should open a new session.</returns>
        /// <exception cref="IOException">The registry is full.</exception>
        private bool Reserve(Dictionary<string, AssistantSession> sessions, DHTPeer assistant, int limit)
        {
            lock (_context.Gate)
            {
                if (sessions.TryGetValue(assistant.NodeId, out var existing))
                {
                    if (assistant.Sequence >= existing.Peer.Sequence)
                    {
                        existing.Peer = assistant;
                    }
                    if (!existing.Work.IsCompleted)
                    {
                        return false;
                    }
                    sessions.Remove(assistant.NodeId);
                }
                if (sessions.Count >= limit)
                {
                    throw new IOException("The assistant session limit was reached.");
                }
                return true;
            }
        }
    }
}
