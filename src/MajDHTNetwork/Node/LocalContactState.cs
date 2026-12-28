using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Owns the signed local contact, which names the Traversal nodes this node is registered with.</summary>
    internal sealed class LocalContactState
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The sessions this node keeps with Traversal nodes.</summary>
        private readonly AssistantSessionTable _sessions;
        /// <summary>Announces a changed advertisement; called under the state lock.</summary>
        private readonly Action _contactChanged;
        /// <summary>The current signed contact, refreshed during maintenance.</summary>
        private DHTContact? _self;

        /// <inheritdoc cref="MajDHTNode.LocalContact" />
        internal DHTContact LocalContact
        {
            get
            {
                _context.EnsureRunning();
                lock (_context.Gate)
                {
                    return _self!;
                }
            }
        }

        /// <summary>Gets the current signed contact of a started node.</summary>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal DHTContact CurrentLocked => _self!;

        /// <summary>Creates a state without a contact.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="sessions">The sessions this node keeps with Traversal nodes.</param>
        /// <param name="contactChanged">Called under the state lock after the advertisement of an existing contact changed.</param>
        internal LocalContactState(NodeContext context, AssistantSessionTable sessions, Action contactChanged)
        {
            _context = context;
            _sessions = sessions;
            _contactChanged = contactChanged;
        }

        /// <summary>Re-signs the local contact and schedules an announcement when its advertisement changed.</summary>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void RefreshLocalContactLocked()
        {
            var next = DHTContact.Create(_context.Identity, HintsLocked());
            var changed = _self != null && !_self.SameAdvertisement(next);
            _self = next;
            if (changed)
            {
                _context.Log(LogLevel.Information, "Local contact advertisement changed.");
                _contactChanged();
            }
        }

        /// <summary>Selects Traversal nodes with live sessions as hints, preferring distinct networks.</summary>
        /// <returns>At most three hints.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        private List<DHTTraversalNode> HintsLocked()
        {
            var selected = new List<DHTPeer>();
            var deferred = new List<DHTPeer>();
            foreach (var session in _sessions.SessionsLocked())
            {
                if (!session.IsLiveAt(DateTimeOffset.UtcNow, _context.Options.NatRegistrationLifetime))
                {
                    continue;
                }
                var peer = session.Peer;
                var isDistinct = !selected.Exists(other => SharesNetwork(other, peer));
                (isDistinct ? selected : deferred).Add(peer);
            }
            selected.AddRange(deferred);
            var result = new List<DHTTraversalNode>(DHTContact.MaxHints);
            foreach (var peer in selected)
            {
                var hint = DHTTraversalNode.FromPeer(peer);
                if (hint != null && result.Count < DHTContact.MaxHints)
                {
                    result.Add(hint);
                }
            }
            return result;
        }

        /// <summary>Checks whether two peers were observed in the same network.</summary>
        /// <param name="left">The first peer.</param>
        /// <param name="right">The second peer.</param>
        /// <returns>Whether any pair of observed endpoints shares a network prefix.</returns>
        private static bool SharesNetwork(DHTPeer left, DHTPeer right)
        {
            foreach (var a in left.Endpoints)
            {
                foreach (var b in right.Endpoints)
                {
                    if (NetworkScope.SameNetwork(a.NetworkAddress, b.NetworkAddress))
                    {
                        return true;
                    }
                }
            }
            return false;
        }
    }
}
