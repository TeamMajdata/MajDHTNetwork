using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds the traversal registrations other nodes keep with this node.</summary>
    internal sealed class HostedRegistry
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The bounded registrations hosted by this Traversal node, keyed by registrant identifier.</summary>
        private readonly Dictionary<string, HostedRegistration> _traversalRegistrations = new Dictionary<string, HostedRegistration>();

        /// <summary>Creates an empty registry.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        internal HostedRegistry(NodeContext context)
        {
            _context = context;
        }

        /// <summary>
        /// Records the observed source of an authenticated registrant, admitting a new registrant only when the action opens a
        /// registration and the registry has room.
        /// </summary>
        /// <param name="registrant">The authenticated registrant.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The observed source endpoint.</param>
        /// <param name="admit">Whether an unknown registrant may be added.</param>
        /// <returns>The registration with the refreshed binding.</returns>
        /// <exception cref="IOException">The registrant is unknown and cannot be admitted, or the registry is full.</exception>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal HostedRegistration RegisterTraversalLocked(DHTContact registrant, DHTTransport transport, IPEndPoint source, bool admit)
        {
            var expiry = DateTimeOffset.UtcNow + _context.Options.NatRegistrationLifetime;
            if (expiry > registrant.ExpiresAt)
            {
                expiry = registrant.ExpiresAt;
            }
            if (!_traversalRegistrations.TryGetValue(registrant.NodeId, out var registration))
            {
                if (!admit || _traversalRegistrations.Count >= _context.Options.MaxNatRegistrations)
                {
                    throw new IOException("The registration is absent or the registry is full.");
                }
                registration = new HostedRegistration(registrant);
                _traversalRegistrations.Add(registrant.NodeId, registration);
            }
            registration.Peer = registrant;
            registration.Bindings[transport] = new ObservedRoute(NetworkScope.CopyEndpoint(source), expiry);
            return registration;
        }

        /// <summary>Finds a traversal registration.</summary>
        /// <param name="nodeId">The registrant identifier.</param>
        /// <returns>The registration, or null when the node holds none.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal HostedRegistration? FindTraversalLocked(string nodeId)
        {
            return _traversalRegistrations.TryGetValue(nodeId, out var registration) ? registration : null;
        }

        /// <summary>Finds the live binding of a node that holds a traversal registration with this node.</summary>
        /// <param name="nodeId">The registrant identifier.</param>
        /// <param name="transport">The transport.</param>
        /// <param name="route">The live binding.</param>
        /// <returns>Whether a live binding exists.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal bool TryGetHostedBindingLocked(string nodeId, DHTTransport transport, out ObservedRoute route)
        {
            if (_traversalRegistrations.TryGetValue(nodeId, out var registration) && !registration.Peer.IsExpired
                && registration.Bindings.TryGetValue(transport, out route) && route.ExpiresAt > DateTimeOffset.UtcNow)
            {
                return true;
            }
            route = default;
            return false;
        }

        /// <summary>Checks whether a node holds a live traversal registration with this node.</summary>
        /// <param name="nodeId">The node identifier.</param>
        /// <returns>Whether a live binding exists on any transport.</returns>
        internal bool HoldsRegistration(string nodeId)
        {
            lock (_context.Gate)
            {
                return TryGetHostedBindingLocked(nodeId, DHTTransport.Tcp, out _) || TryGetHostedBindingLocked(nodeId, DHTTransport.Udp, out _);
            }
        }

        /// <summary>Reclaims expired bindings and registrants.</summary>
        /// <param name="now">The current time.</param>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void PruneLocked(DateTimeOffset now)
        {
            var removed = new List<string>();
            foreach (var entry in _traversalRegistrations)
            {
                for (var index = 0; index < 2; index++)
                {
                    var transport = index == 0 ? DHTTransport.Tcp : DHTTransport.Udp;
                    if (entry.Value.Bindings.TryGetValue(transport, out var binding) && binding.ExpiresAt <= now)
                    {
                        entry.Value.Bindings.Remove(transport);
                    }
                }
                if (entry.Value.Peer.IsExpired || entry.Value.Bindings.Count == 0)
                {
                    removed.Add(entry.Key);
                }
            }
            foreach (var id in removed)
            {
                _traversalRegistrations.Remove(id);
            }
        }
    }
}
