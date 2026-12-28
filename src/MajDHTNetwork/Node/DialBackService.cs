using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Arranges dial-backs for registered clients and sends the bounded probes other Traversal nodes delegate to this node.</summary>
    internal sealed class DialBackService
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The owned socket listeners and exchange implementation.</summary>
        private readonly SocketTransport _transport;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The authenticated exchange with one peer endpoint.</summary>
        private readonly PeerExchange _exchange;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The sliding-window quotas of work done on behalf of peers.</summary>
        private readonly ProbeQuota _quota;
        /// <summary>The authenticated requests to peers.</summary>
        private readonly RequestClient _requests;
        /// <summary>The pause between rounds of rejected or unanswered dial-back probes.</summary>
        private static readonly TimeSpan s_probeRetryInterval = TimeSpan.FromMilliseconds(100);
        /// <summary>The maximum dial-back delegations accepted from one Traversal node per quota window.</summary>
        private const int ProbesPerDelegator = 10;
        /// <summary>The maximum dial-backs sent to one target address per quota window.</summary>
        private const int ProbesPerTarget = 4;
        /// <summary>The maximum dial-back requests a Traversal node accepts from one requester per quota window.</summary>
        internal const int DialBacksPerRequester = 3;
        /// <summary>The maximum probe rounds a helper sends for one delegation, bounding traffic towards an arbitrary target.</summary>
        internal const int MaxProbeRounds = 5;
        /// <summary>The number of helpers a Traversal node asks before rejecting a dial-back request.</summary>
        private const int DialBackHelperAttempts = 3;
        /// <summary>The helper-side probes still running.</summary>
        private readonly List<Task> _probeWork = new List<Task>();

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="quota">The sliding-window quotas of work done on behalf of peers.</param>
        /// <param name="requests">The authenticated requests to peers.</param>
        internal DialBackService(PeerLink link, PeerDirectory peers, ProbeQuota quota, RequestClient requests)
        {
            _context = link.Context;
            _transport = link.Transport;
            _contact = link.Contact;
            _exchange = link.Exchange;
            _peers = peers;
            _quota = quota;
            _requests = requests;
        }

        /// <summary>Arranges a dial-back by an independent helper on behalf of a registered client.</summary>
        /// <param name="packet">The authenticated client request.</param>
        /// <param name="request">The remaining request arguments.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The client's observed endpoint, which is the only permitted dial-back address.</param>
        /// <param name="response">The encoder receiving the observed endpoint, helper identity, nonce, expiry and candidate ports.</param>
        /// <param name="cancellationToken">The handler lifetime.</param>
        /// <returns>Completion after a helper accepted the dial-back and the arrangement was written.</returns>
        /// <exception cref="IOException">The requester exceeded its quota or no helper accepted the dial-back.</exception>
        /// <exception cref="InvalidDataException">The request is malformed.</exception>
        internal async Task DispatchDialBackAsync(Packet packet, Wire request, DHTTransport transport, IPEndPoint source, Wire response,
            CancellationToken cancellationToken)
        {
            lock (_context.Gate)
            {
                // Each request makes this node contact helpers, so a requester cannot use it as a traffic multiplier.
                if (!_quota.TakeProbeQuotaLocked("requester:" + packet.Sender.NodeId, DialBacksPerRequester))
                {
                    throw new IOException("The dial-back request quota was reached.");
                }
            }
            var ports = new List<int> { source.Port };
            foreach (var port in TraversalMessage.ReadDialBackRequest(request))
            {
                if (!ports.Contains(port))
                {
                    ports.Add(port);
                }
            }
            var nonce = Crypto.Random(16);
            var expiresAt = DateTimeOffset.UtcNow + _context.Options.NatTraversalTimeout;
            using var assist = new Wire();
            TraversalMessage.WriteDialBackAssistRequest(assist, new DialBackDelegation(packet.Sender, transport, source.Address, ports, nonce, expiresAt));
            var attempts = 0;
            foreach (var helper in DialBackHelpers(packet.Sender, source, transport))
            {
                if (attempts++ >= DialBackHelperAttempts)
                {
                    break;
                }
                try
                {
                    using var acceptance = await _requests.RequestAsync(helper, Operation.Traversal, assist.WrittenMemory, cancellationToken, RequestRouting.DirectOnly)
                        .ConfigureAwait(false);
                }
                catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _context.Log(LogLevel.Debug, "Dial-back helper declined: ", exception);
                    continue;
                }
                TraversalMessage.WriteDialBackResponse(response, new DialBackArrangement(source, helper.NodeId, nonce, expiresAt, ports));
                return;
            }
            throw new IOException("No independent dial-back helper is available.");
        }

        /// <summary>Accepts a Traversal node's dial-back delegation and probes the client's observed address in the background.</summary>
        /// <param name="packet">The authenticated delegation request.</param>
        /// <param name="request">The remaining request arguments.</param>
        /// <exception cref="IOException">The delegator or target exceeded a quota, or the target scope is not permitted.</exception>
        /// <exception cref="InvalidDataException">The delegation is malformed, expired or not sent by a Traversal node.</exception>
        internal void DispatchDialBackAssist(Packet packet, Wire request)
        {
            if ((packet.Sender.Capabilities & DHTCapabilities.Traversal) == 0)
            {
                throw new InvalidDataException("Only Traversal nodes may delegate dial-backs.");
            }
            var delegation = TraversalMessage.ReadDialBackAssistRequest(request);
            var owner = delegation.Owner;
            var target = delegation.TargetAddress;
            var expiresAt = delegation.ExpiresAt;
            var isIndependentOwner = owner.NodeId != _context.NodeId && _context.HasRequiredWork(owner) && owner.NodeId != packet.Sender.NodeId;
            var hasValidLifetime = expiresAt > DateTimeOffset.UtcNow && expiresAt <= DateTimeOffset.UtcNow.AddMinutes(2);
            if (!isIndependentOwner || !hasValidLifetime)
            {
                throw new InvalidDataException("Invalid dial-back delegation.");
            }
            if (!IsPermittedProbeTarget(target))
            {
                throw new IOException("The dial-back target scope is not reachable from this helper.");
            }
            lock (_context.Gate)
            {
                if (!_quota.TakeProbeQuotaLocked("delegator:" + packet.Sender.NodeId, ProbesPerDelegator)
                    || !_quota.TakeProbeQuotaLocked("target:" + target, ProbesPerTarget))
                {
                    throw new IOException("The dial-back quota was reached.");
                }
                _probeWork.RemoveAll(work => work.IsCompleted);
                if (_probeWork.Count >= _context.Options.MaxConcurrentRequests)
                {
                    throw new IOException("The dial-back helper is busy.");
                }
                // The probes outlive the request frame, so the nonce is copied out of it.
                _probeWork.Add(SendProbesAsync(owner, delegation.Transport, target, delegation.Ports, delegation.Nonce.ToArray(), expiresAt));
            }
        }

        /// <summary>Lists the probe tasks for shutdown draining.</summary>
        /// <returns>A snapshot of the retained tasks.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal List<Task> WorkLocked()
        {
            return new List<Task>(_probeWork);
        }

        /// <summary>Lists public Traversal nodes observed in networks distinct from the client and this node as dial-back helpers.</summary>
        /// <param name="client">The client requesting the dial-back.</param>
        /// <param name="source">The client's observed endpoint.</param>
        /// <param name="transport">The transport to dial.</param>
        /// <returns>Candidate helpers, one per network, in random order.</returns>
        private List<DHTPeer> DialBackHelpers(DHTContact client, IPEndPoint source, DHTTransport transport)
        {
            var own = new List<IPAddress>(_contact.ExternalAddresses);
            foreach (var address in _context.Options.ListenAddresses)
            {
                if (!NetworkScope.IsWildcard(address))
                {
                    own.Add(address);
                }
            }
            // One candidate per network, in random order: a client cannot steer the choice by minting identities near its own
            // node identifier, and one operator network cannot supply every helper.
            var byNetwork = new Dictionary<string, List<DHTPeer>>(StringComparer.Ordinal);
            foreach (var peer in _peers.RoutedPeers(client.NodeId, 256))
            {
                if (peer.NodeId == client.NodeId || peer.NodeId == _context.NodeId || peer.Reachability != DHTReachability.Public
                    || (peer.Capabilities & DHTCapabilities.Traversal) == 0)
                {
                    continue;
                }
                foreach (var endpoint in peer.Endpoints)
                {
                    var address = endpoint.NetworkAddress;
                    if (endpoint.Port(transport) == 0 || address.AddressFamily != source.AddressFamily || NetworkScope.SameNetwork(address, source.Address))
                    {
                        continue;
                    }
                    var distinct = true;
                    foreach (var local in own)
                    {
                        distinct &= !NetworkScope.SameNetwork(address, local);
                    }
                    if (distinct)
                    {
                        var key = NetworkScope.NetworkKey(address);
                        if (!byNetwork.TryGetValue(key, out var members))
                        {
                            members = new List<DHTPeer>();
                            byNetwork.Add(key, members);
                        }
                        members.Add(peer);
                        break;
                    }
                }
            }
            var result = new List<DHTPeer>(byNetwork.Count);
            foreach (var members in byNetwork.Values)
            {
                result.Add(members[RandomNumberGenerator.GetInt32(members.Count)]);
            }
            Crypto.Shuffle(result);
            return result;
        }

        /// <summary>Checks whether this helper may send probes to an address scope.</summary>
        /// <param name="target">The client's observed address.</param>
        /// <returns>Whether the target is global, or shares a non-global scope with one of this node's listeners.</returns>
        private bool IsPermittedProbeTarget(IPAddress target)
        {
            var scope = NetworkScope.Classify(target);
            if (scope == NetworkScope.Scope.Global)
            {
                return true;
            }
            if (scope == NetworkScope.Scope.LinkLocal)
            {
                return false;
            }
            foreach (var address in _context.Options.ListenAddresses)
            {
                if (!NetworkScope.IsWildcard(address) && NetworkScope.Classify(address) == scope)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// Probes each candidate port of the client's observed address until one probe is accepted, the bounded rounds are
        /// used up or the dial-back expires.
        /// </summary>
        /// <param name="owner">The client whose reachability is checked.</param>
        /// <param name="transport">The transport to dial.</param>
        /// <param name="target">The observed client address.</param>
        /// <param name="ports">The candidate ports.</param>
        /// <param name="nonce">The nonce issued by the Traversal node.</param>
        /// <param name="expiresAt">The dial-back expiry.</param>
        /// <returns>Completion after a probe was accepted or the probe budget was spent.</returns>
        /// <remarks>
        /// The client registers its pending job only after the Traversal node answers, which can be later than the first probe,
        /// so a rejected probe is retried with a fresh request identifier. A delegator can name any target, so the helper never
        /// sends more than <see cref="MaxProbeRounds"/> rounds and never probes longer than its own traversal budget.
        /// </remarks>
        private async Task SendProbesAsync(DHTContact owner, DHTTransport transport, IPAddress target, IReadOnlyList<int> ports, byte[] nonce,
            DateTimeOffset expiresAt)
        {
            await Task.Yield();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_context.Lifetime);
            var remaining = expiresAt - DateTimeOffset.UtcNow;
            if (remaining > _context.Options.NatTraversalTimeout)
            {
                remaining = _context.Options.NatTraversalTimeout;
            }
            timeout.CancelAfter(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero);
            try
            {
                for (var round = 0; round < MaxProbeRounds; round++)
                {
                    for (var index = 0; index < ports.Count; index++)
                    {
                        if (await SendProbeAsync(owner, transport, new IPEndPoint(target, ports[index]), nonce, index, timeout.Token)
                            .ConfigureAwait(false))
                        {
                            _context.Log(LogLevel.Debug, "Dial-back probe reached its target.");
                            return;
                        }
                    }
                    if (round + 1 < MaxProbeRounds)
                    {
                        await Task.Delay(s_probeRetryInterval, timeout.Token).ConfigureAwait(false);
                    }
                }
                _context.Log(LogLevel.Debug, "Dial-back probes did not reach their target.");
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested)
            {
                _context.Log(LogLevel.Debug, "Dial-back probes expired without reaching their target.");
            }
        }

        /// <summary>Sends one authenticated probe.</summary>
        /// <param name="owner">The client whose reachability is checked.</param>
        /// <param name="transport">The transport to dial.</param>
        /// <param name="endpoint">The candidate endpoint.</param>
        /// <param name="nonce">The nonce issued by the Traversal node.</param>
        /// <param name="index">The candidate port index.</param>
        /// <param name="cancellationToken">The dial-back lifetime.</param>
        /// <returns>Whether the client accepted the probe.</returns>
        /// <exception cref="OperationCanceledException">The dial-back expired or the node stopped.</exception>
        private async Task<bool> SendProbeAsync(DHTContact owner, DHTTransport transport, IPEndPoint endpoint, byte[] nonce, int index,
            CancellationToken cancellationToken)
        {
            try
            {
                using var body = new Wire();
                ProbeMessage.WriteRequest(body, nonce, index);
                var probe = new Packet(_contact.LocalContact, Crypto.Random(16), (byte)Operation.Probe, body.ToArray());
                var encoded = await _transport.ExchangeAtAsync(transport, endpoint, probe.Seal(_context.Identity, owner), cancellationToken)
                    .ConfigureAwait(false);
                using var response = _exchange.AuthenticateResponse(encoded, owner, probe);
                ResponseStatus.ReadResult(response.Packet.Body);
                return true;
            }
            catch (Exception exception) when (PeerExchange.IsPeerFailure(exception) || exception is InvalidOperationException)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return false;
            }
        }
    }
}
