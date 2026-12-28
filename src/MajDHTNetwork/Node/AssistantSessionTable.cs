using System.Collections.Generic;
using System.IO;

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
    }
}
