using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Guards the routing table: admits authenticated peers, verifies inbound senders and lists lookup hops.</summary>
    internal sealed class PeerDirectory
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The authenticated exchange with one peer endpoint.</summary>
        private readonly PeerExchange _exchange;
        /// <summary>The registrations and forwarding sessions other nodes hold with this node.</summary>
        private readonly HostedRegistry _hosted;
        /// <summary>The sliding-window quotas of work done on behalf of peers.</summary>
        private readonly ProbeQuota _quota;
        /// <summary>The caller-supplied or default routing table.</summary>
        private readonly IDHTRoutingTable _routing;
        /// <summary>The maximum inbound senders verified concurrently.</summary>
        private const int MaxPendingVerifications = 16;
        /// <summary>The maximum inbound senders verified per source network and quota window.</summary>
        internal const int VerificationsPerNetwork = 8;
        /// <summary>The node identifiers whose verification is in progress.</summary>
        private readonly HashSet<string> _verifying = new HashSet<string>(StringComparer.Ordinal);
        /// <summary>The verification tasks still running.</summary>
        private readonly List<Task> _verificationWork = new List<Task>();

        /// <summary>Creates a directory over a routing table that is already bound to the node.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="hosted">The registrations and forwarding sessions other nodes hold with this node.</param>
        /// <param name="quota">The sliding-window quotas of work done on behalf of peers.</param>
        /// <param name="routing">The caller-supplied or default routing table.</param>
        internal PeerDirectory(PeerLink link, HostedRegistry hosted, ProbeQuota quota, IDHTRoutingTable routing)
        {
            _context = link.Context;
            _contact = link.Contact;
            _exchange = link.Exchange;
            _hosted = hosted;
            _quota = quota;
            _routing = routing;
        }

        /// <summary>Queries the routing table and discards entries that must never be used as lookup hops.</summary>
        /// <param name="routingId">The lowercase SHA-256 target identifier.</param>
        /// <param name="count">The maximum number of peers.</param>
        /// <returns>Distinct live non-private remote peers in the table's order, each at the endpoints observed for it.</returns>
        internal List<DHTPeer> RoutedPeers(string routingId, int count)
        {
            var result = new List<DHTPeer>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var peer in _routing.Closest(routingId, count) ?? Array.Empty<DHTPeer>())
            {
                if (result.Count >= count)
                {
                    break;
                }
                if (peer == null)
                {
                    continue;
                }
                var isUnusable = peer.IsExpired || peer.NodeId == _context.NodeId || peer.Reachability == DHTReachability.Private;
                if (isUnusable || !seen.Add(peer.NodeId))
                {
                    continue;
                }
                result.Add(peer);
            }
            return result;
        }

        /// <summary>Offers an authenticated contact to the routing table unless it can only be reached through forwarders.</summary>
        /// <param name="contact">The authenticated contact.</param>
        /// <param name="observed">
        /// The endpoint this node exchanged an authenticated packet with, or null to refresh a known contact only, such as after a
        /// response over a punched route, a hosted registration or a Forwarder.
        /// </param>
        /// <remarks>
        /// Private nodes participate as clients: they are never returned as lookup hops, and a node that becomes private
        /// is removed together with its earlier contact.
        /// </remarks>
        internal void ObservePeer(DHTContact contact, DHTEndpoint? observed)
        {
            if (contact.Reachability == DHTReachability.Private)
            {
                _routing.Remove(contact.NodeId);
            }
            else
            {
                _routing.Observe(contact, observed);
            }
        }

        /// <summary>
        /// Handles the sender of an inbound request: a known contact is refreshed, and a sender that is unknown or sends from a
        /// source this node never observed for it is queued for a bounded verification at that source before the source can
        /// enter the routing table.
        /// </summary>
        /// <param name="sender">The authenticated sender.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The observed source endpoint.</param>
        /// <remarks>
        /// Nodes send from their listening ports, so an honest directly reachable node answers a Ping at the endpoint its
        /// request came from, and a known node that restarted on another port or behind a new NAT mapping is learned at its
        /// new source as soon as it sends a request. A sender with unknown reachability that holds a traversal registration
        /// or forwarding session with this node asked for NAT assistance, so its source stays unverified until a dial-back
        /// makes its contact public.
        /// </remarks>
        internal void AdmitInbound(DHTContact sender, DHTTransport transport, IPEndPoint source)
        {
            if (sender.Reachability == DHTReachability.Private)
            {
                _routing.Remove(sender.NodeId);
                return;
            }
            _routing.Observe(sender, null);
            if (sender.Reachability == DHTReachability.Unknown && _hosted.HoldsHostedSession(sender.NodeId))
            {
                return;
            }
            if (IsRoutedAt(sender.NodeId, transport, source))
            {
                return;
            }
            ScheduleVerification(DHTPeer.Observed(sender, transport, source));
        }

        /// <summary>Removes a peer that proved unusable as a lookup hop.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        internal void Forget(string nodeId)
        {
            _routing.Remove(nodeId);
        }

        /// <summary>Lists the verifications of inbound senders for shutdown draining.</summary>
        /// <returns>A snapshot of the retained tasks.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal List<Task> VerificationWorkLocked()
        {
            return new List<Task>(_verificationWork);
        }

        /// <summary>Checks whether the routing table already holds a node at a socket endpoint it observed itself.</summary>
        /// <param name="nodeId">The node identifier.</param>
        /// <param name="transport">The transport of the endpoint.</param>
        /// <param name="endpoint">The socket endpoint.</param>
        /// <returns>Whether the node is routed and was observed at that endpoint over that transport.</returns>
        private bool IsRoutedAt(string nodeId, DHTTransport transport, IPEndPoint endpoint)
        {
            foreach (var routed in _routing.Closest(nodeId, 1) ?? Array.Empty<DHTPeer>())
            {
                if (routed?.NodeId == nodeId)
                {
                    return routed.WasObservedAt(transport, endpoint);
                }
            }
            return false;
        }

        /// <summary>
        /// Starts a bounded, rate-limited verification of an inbound sender at its observed source endpoint. A sender that is
        /// verified at a source it was not routed at before is admitted there, and an already routed sender has the new
        /// source merged into its observed endpoints.
        /// </summary>
        /// <param name="candidate">The candidate at its observed source.</param>
        private void ScheduleVerification(DHTPeer candidate)
        {
            var source = candidate.Endpoints[0].NetworkAddress;
            lock (_context.Gate)
            {
                var isInactive = !_context.IsRunning;
                var isQueueFull = _verifying.Count >= MaxPendingVerifications;
                var isAlreadyPending = _verifying.Contains(candidate.NodeId);
                // The quota is consumed when it is checked, so it is taken only for a verification that can start.
                if (isInactive || isQueueFull || isAlreadyPending
                    || !_quota.TakeProbeQuotaLocked("verify:" + NetworkScope.NetworkKey(source), VerificationsPerNetwork))
                {
                    return;
                }
                _verifying.Add(candidate.NodeId);
                _verificationWork.RemoveAll(work => work.IsCompleted);
                _verificationWork.Add(VerifyCandidateAsync(candidate));
            }
        }

        /// <summary>Pings a candidate at its observed source; an authenticated answer admits it there through <see cref="ObservePeer"/>.</summary>
        /// <param name="candidate">The candidate at its observed source.</param>
        /// <returns>Completion after the verification attempt.</returns>
        private async Task VerifyCandidateAsync(DHTPeer candidate)
        {
            await Task.Yield();
            try
            {
                var observed = candidate.Endpoints[0];
                var transport = observed.TcpPort != 0 ? DHTTransport.Tcp : DHTTransport.Udp;
                var request = new Packet(_contact.LocalContact, Crypto.Random(16), (byte)Operation.Ping, ReadOnlyMemory<byte>.Empty);
                // The exchange is pinned to the observed source, so a hosted registration or punched route cannot stand in for it.
                var encoded = await _exchange.ExchangeCountedAsync(candidate, transport, observed.ToIPEndPoint(transport)!, request.Seal(_context.Identity, candidate.Contact),
                    _context.Lifetime).ConfigureAwait(false);
                using var response = _exchange.AuthenticateResponse(encoded, candidate.Contact, request);
                ResponseStatus.ReadResult(response.Packet.Body);
                ObservePeer(response.Packet.Sender, observed);
            }
            catch (Exception exception) when (PeerExchange.IsPeerFailure(exception) || exception is OperationCanceledException
                || exception is InvalidOperationException)
            {
                _context.Log(LogLevel.Debug, "Candidate verification failed: ", exception);
            }
            finally
            {
                lock (_context.Gate)
                {
                    _verifying.Remove(candidate.NodeId);
                }
            }
        }
    }
}
