using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Owns the signed local contact and the evidence it is built from: observed endpoints, external addresses and dial-back results.</summary>
    internal sealed class LocalContactState
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The sessions this node keeps with Traversal nodes and Forwarders.</summary>
        private readonly AssistantSessionTable _sessions;
        /// <summary>Announces a changed advertisement; called under the state lock.</summary>
        private readonly Action _contactChanged;
        /// <summary>Checks reachability at a new external address; called under the state lock.</summary>
        private readonly Action _externalAddressChanged;
        /// <summary>The lease of a public contact.</summary>
        private static readonly TimeSpan s_publicContactLifetime = TimeSpan.FromDays(1);
        /// <summary>The lease of a contact whose reachability is unknown or that depends on hinted forwarders.</summary>
        private static readonly TimeSpan s_unverifiedContactLifetime = TimeSpan.FromHours(1);
        /// <summary>How long an observed endpoint counts towards the external-address vote.</summary>
        private static readonly TimeSpan s_observationLifetime = TimeSpan.FromMinutes(10);
        /// <summary>The number of failed dial-backs, from distinct Traversal node networks, that marks the node private.</summary>
        private const int PrivateFailureThreshold = 2;
        /// <summary>The observed endpoints of this node keyed by reporter, address family and transport.</summary>
        private readonly Dictionary<(string Reporter, AddressFamily Family, DHTTransport Transport), EndpointObservation> _observations =
            new Dictionary<(string, AddressFamily, DHTTransport), EndpointObservation>();
        /// <summary>The external addresses confirmed by independent observers, indexed by address family.</summary>
        private readonly Dictionary<AddressFamily, IPAddress> _externalAddresses = new Dictionary<AddressFamily, IPAddress>();
        /// <summary>The endpoints verified by dial-back in the current epoch, indexed by address family.</summary>
        private readonly Dictionary<AddressFamily, VerifiedEndpoint> _verifiedEndpoints = new Dictionary<AddressFamily, VerifiedEndpoint>();
        /// <summary>The Traversal node addresses whose dial-back timed out in the current epoch.</summary>
        private readonly List<IPAddress> _dialBackFailures = new List<IPAddress>();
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

        /// <inheritdoc cref="MajDHTNode.ExternalAddresses" />
        internal IReadOnlyList<IPAddress> ExternalAddresses
        {
            get
            {
                lock (_context.Gate)
                {
                    var result = new List<IPAddress>(_externalAddresses.Count);
                    foreach (var address in _externalAddresses.Values)
                    {
                        result.Add(NetworkScope.CopyAddress(address));
                    }
                    return result.AsReadOnly();
                }
            }
        }

        /// <summary>Creates a state without a contact or evidence.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="sessions">The sessions this node keeps with Traversal nodes and Forwarders.</param>
        /// <param name="contactChanged">Called under the state lock after the advertisement of an existing contact changed.</param>
        /// <param name="externalAddressChanged">Called under the state lock after a confirmed external address was replaced.</param>
        internal LocalContactState(NodeContext context, AssistantSessionTable sessions, Action contactChanged, Action externalAddressChanged)
        {
            _context = context;
            _sessions = sessions;
            _contactChanged = contactChanged;
            _externalAddressChanged = externalAddressChanged;
        }

        /// <summary>Re-signs the local contact and schedules an announcement when its advertisement changed.</summary>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void RefreshLocalContactLocked()
        {
            var next = BuildLocalContactLocked();
            var changed = _self != null && !_self.SameAdvertisement(next);
            _self = next;
            if (changed)
            {
                _context.Log(LogLevel.Information, "Local contact advertisement changed.");
                _contactChanged();
            }
        }

        /// <summary>Records an endpoint observed for this node by an authenticated remote node and updates the external-address vote.</summary>
        /// <param name="reporter">The authenticated observing node.</param>
        /// <param name="reporterAddress">The address this node used to reach the reporter.</param>
        /// <param name="transport">The transport whose mapping was observed.</param>
        /// <param name="observed">The observed source endpoint of this node.</param>
        internal void RecordObservation(DHTContact reporter, IPAddress reporterAddress, DHTTransport transport, IPEndPoint observed)
        {
            var family = observed.AddressFamily;
            lock (_context.Gate)
            {
                var now = DateTimeOffset.UtcNow;
                _observations[(reporter.NodeId, family, transport)] = new EndpointObservation(observed, reporterAddress, now);
                var expired = new List<(string, AddressFamily, DHTTransport)>();
                foreach (var entry in _observations)
                {
                    if (entry.Value.ObservedAt + s_observationLifetime <= now)
                    {
                        expired.Add(entry.Key);
                    }
                }
                foreach (var key in expired)
                {
                    _observations.Remove(key);
                }
                _externalAddresses.TryGetValue(family, out var previous);
                var current = VoteExternalAddressLocked(family);
                var addressChanged = current != null && !current.Equals(previous);
                if (addressChanged)
                {
                    _externalAddresses[family] = current!;
                    if (previous != null)
                    {
                        // A new external address starts a new epoch: earlier dial-back evidence no longer applies.
                        _verifiedEndpoints.Remove(family);
                        _dialBackFailures.Clear();
                        _context.Log(LogLevel.Information, "External address changed; reachability will be checked again.");
                        _externalAddressChanged();
                    }
                    else
                    {
                        _context.Log(LogLevel.Information, "External address confirmed by independent observers.");
                    }
                }
                if (_self != null && (addressChanged || _self.HasEndpointDependentMapping != HasEndpointDependentMappingLocked()))
                {
                    RefreshLocalContactLocked();
                }
            }
        }

        /// <summary>Records one verified external endpoint and re-signs the local contact.</summary>
        /// <param name="address">The observed external address.</param>
        /// <param name="transport">The verified transport.</param>
        /// <param name="port">The verified external port.</param>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void RecordVerifiedLocked(IPAddress address, DHTTransport transport, int port)
        {
            if (!_verifiedEndpoints.TryGetValue(address.AddressFamily, out var verified) || !verified.Address.Equals(address))
            {
                verified = new VerifiedEndpoint(address);
                _verifiedEndpoints[address.AddressFamily] = verified;
            }
            if (transport == DHTTransport.Tcp)
            {
                verified.TcpPort = port;
            }
            else
            {
                verified.UdpPort = port;
            }
            RefreshLocalContactLocked();
        }

        /// <summary>Records a dial-back that timed out, once per Traversal node network, and re-signs the local contact.</summary>
        /// <param name="traversalAddress">The address of the Traversal node that arranged the dial-back.</param>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void RecordDialBackFailureLocked(IPAddress traversalAddress)
        {
            var distinct = true;
            foreach (var failure in _dialBackFailures)
            {
                distinct &= !NetworkScope.SameNetwork(failure, traversalAddress);
            }
            if (distinct)
            {
                _dialBackFailures.Add(traversalAddress);
            }
            RefreshLocalContactLocked();
        }

        /// <summary>Builds the signed local contact from configuration, live assistant sessions and reachability evidence.</summary>
        /// <returns>The freshly signed contact.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        private DHTContact BuildLocalContactLocked()
        {
            var reachable = _context.Options.PubliclyReachable || HasVerifiedEndpointLocked();
            // Public contacts carry no hints: a hinted node must itself be hint-free, so a public assistant stays usable as a hint.
            var hints = reachable ? new List<DHTPeer>() : HintsLocked();
            var reachability = DHTReachability.Unknown;
            if (reachable)
            {
                reachability = DHTReachability.Public;
            }
            else if (_dialBackFailures.Count >= PrivateFailureThreshold && HasForwarder(hints))
            {
                reachability = DHTReachability.Private;
            }
            while (true)
            {
                try
                {
                    return DHTContact.Create(_context.Identity, _context.Options.Capabilities, reachability, HasEndpointDependentMappingLocked(), hints,
                        reachable ? s_publicContactLifetime : s_unverifiedContactLifetime);
                }
                catch (InvalidDataException) when (hints.Count > 1)
                {
                    // Unusually long hinted contacts can exceed the payload limit; one hint always fits, and forwarders come first.
                    hints.RemoveAt(hints.Count - 1);
                }
            }
        }

        /// <summary>Checks whether a dial-back verified this node in the current epoch at its confirmed external address.</summary>
        /// <returns>Whether an independent helper reached this node at the address confirmed by two independent observers.</returns>
        /// <remarks>
        /// A single Traversal node chooses both the reported address and the helper, so a colluding pair could otherwise make this
        /// node claim public reachability at an attacker's address; only the address confirmed by independent observers counts.
        /// The caller must hold the state lock.
        /// </remarks>
        private bool HasVerifiedEndpointLocked()
        {
            foreach (var verified in _verifiedEndpoints.Values)
            {
                if (_externalAddresses.TryGetValue(verified.Address.AddressFamily, out var external) && external.Equals(verified.Address))
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Checks whether a hint list contains a Forwarder, which a private contact needs to stay reachable.</summary>
        /// <param name="hints">The hints.</param>
        /// <returns>Whether a Forwarder is hinted.</returns>
        private static bool HasForwarder(List<DHTPeer> hints)
        {
            foreach (var hint in hints)
            {
                if ((hint.Capabilities & DHTCapabilities.Forwarder) != 0)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Selects public assistants with live sessions as hints: Forwarders first, preferring distinct networks.</summary>
        /// <returns>At most three hints.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        private List<DHTPeer> HintsLocked()
        {
            var result = new List<DHTPeer>();
            var deferred = new List<DHTPeer>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var now = DateTimeOffset.UtcNow;
            foreach (var session in _sessions.SessionsLocked())
            {
                var peer = session.Peer;
                var isExpiring = peer.IsExpired || peer.ExpiresAt <= now.AddMinutes(1);
                var isReachableAssistant = peer.Reachability == DHTReachability.Public && peer.Hints.Count == 0 && peer.Endpoints.Count != 0;
                var fitsHint = peer.Contact.Encoded.Length <= DHTContact.MaxHintLength;
                var isSessionStale = session.LastSuccess + _context.Options.NatRegistrationLifetime <= now;
                var isEligible = !isExpiring && isReachableAssistant && fitsHint && !isSessionStale;
                if (!isEligible || !seen.Add(peer.NodeId))
                {
                    continue;
                }
                var distinct = true;
                foreach (var selected in result)
                {
                    distinct &= !SharesNetwork(selected, peer);
                }
                (distinct ? result : deferred).Add(peer);
            }
            result.AddRange(deferred);
            if (result.Count > DHTContact.MaxHints)
            {
                result.RemoveRange(DHTContact.MaxHints, result.Count - DHTContact.MaxHints);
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

        /// <summary>Checks whether observers reported different ports for the confirmed external address.</summary>
        /// <returns>Whether the NAT mapping depends on the destination endpoint.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        private bool HasEndpointDependentMappingLocked()
        {
            foreach (var external in _externalAddresses)
            {
                for (var index = 0; index < 2; index++)
                {
                    var transport = index == 0 ? DHTTransport.Tcp : DHTTransport.Udp;
                    var port = 0;
                    foreach (var observation in _observations)
                    {
                        if (observation.Key.Family != external.Key || observation.Key.Transport != transport
                            || !observation.Value.Endpoint.Address.Equals(external.Value))
                        {
                            continue;
                        }
                        if (port != 0 && port != observation.Value.Endpoint.Port)
                        {
                            return true;
                        }
                        port = observation.Value.Endpoint.Port;
                    }
                }
            }
            return false;
        }

        /// <summary>Selects the observed address reported by the largest number of distinct networks.</summary>
        /// <param name="family">The address family.</param>
        /// <returns>An address reported by at least two distinct networks, or null.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        private IPAddress? VoteExternalAddressLocked(AddressFamily family)
        {
            IPAddress? best = null;
            var bestVotes = 1;
            foreach (var candidate in _observations)
            {
                if (candidate.Key.Family != family)
                {
                    continue;
                }
                var address = candidate.Value.Endpoint.Address;
                var networks = new List<IPAddress>();
                foreach (var observation in _observations)
                {
                    if (observation.Key.Family != family || !observation.Value.Endpoint.Address.Equals(address))
                    {
                        continue;
                    }
                    var distinct = true;
                    foreach (var network in networks)
                    {
                        distinct &= !NetworkScope.SameNetwork(network, observation.Value.ReporterAddress);
                    }
                    if (distinct)
                    {
                        networks.Add(observation.Value.ReporterAddress);
                    }
                }
                if (networks.Count > bestVotes)
                {
                    best = address;
                    bestVotes = networks.Count;
                }
            }
            return best;
        }
    }
}
