using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds the leases other nodes keep with this node: traversal registrations and forwarding sessions.</summary>
    internal sealed class HostedRegistry
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The bounded registrations hosted by this Traversal node, keyed by registrant identifier.</summary>
        private readonly Dictionary<string, HostedRegistration> _traversalRegistrations = new Dictionary<string, HostedRegistration>();
        /// <summary>The bounded forwarding sessions hosted by this Forwarder, keyed by the node that opened them.</summary>
        private readonly Dictionary<string, HostedRegistration> _forwardSessions = new Dictionary<string, HostedRegistration>();

        /// <summary>Creates empty registries.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        internal HostedRegistry(NodeContext context)
        {
            _context = context;
        }

        /// <summary>Records the observed source of an authenticated registrant in the traversal registrations.</summary>
        /// <param name="registrant">The authenticated registrant.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The observed source endpoint.</param>
        /// <param name="admit">Whether an unknown registrant may be added.</param>
        /// <returns>The registration with the refreshed binding.</returns>
        /// <exception cref="IOException">The registrant is unknown and cannot be admitted, or the registry is full.</exception>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal HostedRegistration RegisterTraversalLocked(DHTContact registrant, DHTTransport transport, IPEndPoint source, bool admit)
        {
            return RegisterHostedLocked(_traversalRegistrations, registrant, transport, source, admit);
        }

        /// <summary>Opens or refreshes a forwarding session at the observed source of an authenticated registrant.</summary>
        /// <param name="registrant">The authenticated registrant.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The observed source endpoint.</param>
        /// <exception cref="IOException">The registry is full.</exception>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void RegisterForwardSessionLocked(DHTContact registrant, DHTTransport transport, IPEndPoint source)
        {
            RegisterHostedLocked(_forwardSessions, registrant, transport, source, true);
        }

        /// <summary>Finds a traversal registration.</summary>
        /// <param name="nodeId">The registrant identifier.</param>
        /// <returns>The registration, or null when the node holds none.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal HostedRegistration? FindTraversalLocked(string nodeId)
        {
            return _traversalRegistrations.TryGetValue(nodeId, out var registration) ? registration : null;
        }

        /// <summary>Finds a forwarding session.</summary>
        /// <param name="nodeId">The identifier of the node that opened the session.</param>
        /// <returns>The session, or null when the node holds none.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal HostedRegistration? FindForwardSessionLocked(string nodeId)
        {
            return _forwardSessions.TryGetValue(nodeId, out var session) ? session : null;
        }

        /// <summary>Finds the live binding of a node that holds a traversal registration or forwarding session with this node.</summary>
        /// <param name="nodeId">The registrant identifier.</param>
        /// <param name="transport">The transport.</param>
        /// <param name="route">The live binding.</param>
        /// <returns>Whether a live binding exists.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal bool TryGetHostedBindingLocked(string nodeId, DHTTransport transport, out ObservedRoute route)
        {
            var now = DateTimeOffset.UtcNow;
            foreach (var registry in new[] { _traversalRegistrations, _forwardSessions })
            {
                if (registry.TryGetValue(nodeId, out var registration) && !registration.Peer.IsExpired
                    && registration.Bindings.TryGetValue(transport, out route) && route.ExpiresAt > now)
                {
                    return true;
                }
            }
            route = default;
            return false;
        }

        /// <summary>Checks whether a node holds a live traversal registration or forwarding session with this node.</summary>
        /// <param name="nodeId">The node identifier.</param>
        /// <returns>Whether a live binding exists on any transport.</returns>
        internal bool HoldsHostedSession(string nodeId)
        {
            lock (_context.Gate)
            {
                return TryGetHostedBindingLocked(nodeId, DHTTransport.Tcp, out _) || TryGetHostedBindingLocked(nodeId, DHTTransport.Udp, out _);
            }
        }

        /// <summary>Reclaims expired bindings and registrants of both registries.</summary>
        /// <param name="now">The current time.</param>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void PruneLocked(DateTimeOffset now)
        {
            PruneHostedLocked(_traversalRegistrations, now);
            PruneHostedLocked(_forwardSessions, now);
        }

        /// <summary>
        /// Records the observed source of an authenticated registrant in one hosted registry, admitting a new registrant only
        /// when the action opens a registration and the registry has room.
        /// </summary>
        /// <param name="registry">The traversal registrations or the forwarding sessions.</param>
        /// <param name="registrant">The authenticated registrant.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The observed source endpoint.</param>
        /// <param name="admit">Whether an unknown registrant may be added.</param>
        /// <returns>The registration with the refreshed binding.</returns>
        /// <exception cref="IOException">The registrant is unknown and cannot be admitted, or the registry is full.</exception>
        /// <remarks>The caller must hold the state lock.</remarks>
        private HostedRegistration RegisterHostedLocked(Dictionary<string, HostedRegistration> registry, DHTContact registrant, DHTTransport transport,
            IPEndPoint source, bool admit)
        {
            var expiry = DateTimeOffset.UtcNow + _context.Options.NatRegistrationLifetime;
            if (expiry > registrant.ExpiresAt)
            {
                expiry = registrant.ExpiresAt;
            }
            if (!registry.TryGetValue(registrant.NodeId, out var registration))
            {
                if (!admit || registry.Count >= _context.Options.MaxNatRegistrations)
                {
                    throw new IOException("The registration is absent or the registry is full.");
                }
                registration = new HostedRegistration(registrant);
                registry.Add(registrant.NodeId, registration);
            }
            registration.Peer = registrant;
            registration.Bindings[transport] = new ObservedRoute(NetworkScope.CopyEndpoint(source), expiry);
            return registration;
        }

        /// <summary>Reclaims expired bindings and registrants of one hosted registry.</summary>
        /// <param name="registry">The traversal registrations or the forwarding sessions.</param>
        /// <param name="now">The current time.</param>
        /// <remarks>The caller must hold the state lock.</remarks>
        private static void PruneHostedLocked(Dictionary<string, HostedRegistration> registry, DateTimeOffset now)
        {
            var removed = new List<string>();
            foreach (var entry in registry)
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
                registry.Remove(id);
            }
        }
    }
}
