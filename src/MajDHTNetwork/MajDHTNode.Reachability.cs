using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork
{
    public sealed partial class MajDHTNode
    {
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
        /// <summary>The pending local dial-back jobs keyed by their hexadecimal nonce.</summary>
        private readonly Dictionary<string, DialBackJob> _dialBacks = new Dictionary<string, DialBackJob>();
        /// <summary>The helper-side probes still running.</summary>
        private readonly List<Task> _probeWork = new List<Task>();
        /// <summary>The running reachability check.</summary>
        private Task _reachabilityWork = Task.CompletedTask;
        /// <summary>Whether another reachability check was requested while one was running.</summary>
        private bool _reachabilityRerun;
        /// <summary>The start of the most recent reachability check.</summary>
        private DateTimeOffset _lastReachabilityCheck = DateTimeOffset.MinValue;
        /// <summary>The pending announcement of a changed local contact.</summary>
        private Task _contactAnnouncement = Task.CompletedTask;

        /// <summary>Schedules an announcement of the changed local contact unless one is already pending.</summary>
        /// <remarks>The caller must hold the state lock.</remarks>
        private void ScheduleContactAnnouncementLocked()
        {
            if (_contactAnnouncement.IsCompleted && !_context.Lifetime.IsCancellationRequested)
            {
                _contactAnnouncement = AnnounceContactAsync();
            }
        }

        /// <summary>Gets the delay that coalesces several contact changes into one announcement.</summary>
        internal static TimeSpan ContactAnnouncementDelay { get; } = TimeSpan.FromSeconds(5);

        /// <summary>Starts a reachability check, or schedules another pass when one is already running.</summary>
        private void TriggerReachabilityCheck()
        {
            lock (_context.Gate)
            {
                var isCheckUnneeded = !_context.Options.EnableNatTraversal || _context.Options.PubliclyReachable;
                var isInactive = !_context.IsRunning;
                if (isCheckUnneeded || isInactive)
                {
                    return;
                }
                if (!_reachabilityWork.IsCompleted)
                {
                    _reachabilityRerun = true;
                    return;
                }
                _reachabilityWork = RunReachabilityChecksAsync();
            }
        }

        /// <summary>Asks the registered Traversal nodes to arrange dial-backs until each transport is verified or every node was tried.</summary>
        /// <returns>Completion after the requested passes.</returns>
        private async Task RunReachabilityChecksAsync()
        {
            await Task.Yield();
            try
            {
                while (true)
                {
                    List<DHTPeer> traversalNodes;
                    lock (_context.Gate)
                    {
                        _reachabilityRerun = false;
                        _lastReachabilityCheck = DateTimeOffset.UtcNow;
                        traversalNodes = _sessions.TraversalNodesLocked();
                    }
                    for (var index = 0; index < 2; index++)
                    {
                        var transport = index == 0 ? _context.Options.PreferredTransport : NodeContext.OtherTransport(_context.Options.PreferredTransport);
                        foreach (var traversal in traversalNodes)
                        {
                            if (!SupportsAssistantTransport(traversal, transport))
                            {
                                continue;
                            }
                            try
                            {
                                if (await DialBackAsync(traversal, transport, _context.Lifetime).ConfigureAwait(false))
                                {
                                    break;
                                }
                            }
                            catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
                            {
                                _context.Lifetime.ThrowIfCancellationRequested();
                                _context.Log(LogLevel.Debug, "Dial-back request was inconclusive: ", exception);
                            }
                        }
                    }
                    lock (_context.Gate)
                    {
                        if (!_reachabilityRerun || _context.Lifetime.IsCancellationRequested)
                        {
                            return;
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (_context.Lifetime.IsCancellationRequested)
            {
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Warning, "Reachability check stopped: ", exception);
            }
        }

        /// <summary>Asks one Traversal node to have an independent helper dial this node back.</summary>
        /// <param name="traversal">The registered Traversal node.</param>
        /// <param name="transport">The transport to verify.</param>
        /// <param name="cancellationToken">The node lifetime.</param>
        /// <returns>True when the helper reached this node; false when the dial-back timed out.</returns>
        /// <exception cref="IOException">The Traversal node could not arrange a dial-back; the result is inconclusive.</exception>
        /// <exception cref="InvalidDataException">The response is malformed.</exception>
        private async Task<bool> DialBackAsync(DHTPeer traversal, DHTTransport transport, CancellationToken cancellationToken)
        {
            var endpoint = AssistantEndpoint(traversal, transport) ?? throw new IOException("The Traversal node has no endpoint for this transport.");
            var localPort = _transport.PortFor(transport, endpoint.AddressFamily);
            if (localPort == 0)
            {
                throw new IOException("This node has no listener for the transport being verified.");
            }
            using var body = new Wire();
            TraversalMessage.WriteDialBackRequest(body, new[] { localPort });
            var response = await RequestAssistantAsync(traversal, Operation.Traversal, transport, body.WrittenMemory, cancellationToken).ConfigureAwait(false);
            DialBackJob job;
            string id;
            using (var arrangementBody = response.Body)
            using (var reader = new Wire(arrangementBody.Bytes))
            {
                var arrangement = TraversalMessage.ReadDialBackResponse(reader);
                var helper = arrangement.HelperId;
                var expiresAt = arrangement.ExpiresAt;
                if (helper == NodeId || helper == traversal.NodeId || expiresAt > DateTimeOffset.UtcNow.AddMinutes(2))
                {
                    throw new InvalidDataException("Invalid dial-back arrangement.");
                }
                _contact.RecordObservation(response.Peer, response.Endpoint.Address, transport, arrangement.Observed);
                id = Crypto.Hex(arrangement.Nonce.Span);
                job = new DialBackJob(helper, transport, arrangement.Observed.Address, arrangement.Ports, expiresAt);
                lock (_context.Gate)
                {
                    if (_dialBacks.Count >= _context.Options.MaxConcurrentRequests || _dialBacks.ContainsKey(id))
                    {
                        throw new IOException("The local dial-back limit was reached.");
                    }
                    _dialBacks.Add(id, job);
                }
            }
            try
            {
                var remaining = job.ExpiresAt - DateTimeOffset.UtcNow;
                if (remaining > _context.Options.NatTraversalTimeout)
                {
                    remaining = _context.Options.NatTraversalTimeout;
                }
                if (remaining > TimeSpan.Zero)
                {
                    await Task.WhenAny(job.Success.Task, Task.Delay(remaining, cancellationToken)).ConfigureAwait(false);
                }
                cancellationToken.ThrowIfCancellationRequested();
                lock (_context.Gate)
                {
                    if (job.Success.Task.IsCompleted)
                    {
                        _contact.RecordVerifiedLocked(job.Address, transport, job.Ports[job.Success.Task.Result]);
                        _context.Log(LogLevel.Information, "Independent dial-back verified public reachability.");
                        return true;
                    }
                    _contact.RecordDialBackFailureLocked(response.Endpoint.Address);
                }
                _context.Log(LogLevel.Information, "Independent dial-back did not reach this node.");
                return false;
            }
            finally
            {
                lock (_context.Gate)
                {
                    _dialBacks.Remove(id);
                }
            }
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
        private async Task DispatchDialBackAsync(Packet packet, Wire request, DHTTransport transport, IPEndPoint source, Wire response,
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
                    using var acceptance = await RequestAsync(helper, Operation.Traversal, assist.WrittenMemory, cancellationToken, allowAssisted: false)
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
                if (peer.NodeId == client.NodeId || peer.NodeId == NodeId || peer.Reachability != DHTReachability.Public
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

        /// <summary>Accepts a Traversal node's dial-back delegation and probes the client's observed address in the background.</summary>
        /// <param name="packet">The authenticated delegation request.</param>
        /// <param name="request">The remaining request arguments.</param>
        /// <exception cref="IOException">The delegator or target exceeded a quota, or the target scope is not permitted.</exception>
        /// <exception cref="InvalidDataException">The delegation is malformed, expired or not sent by a Traversal node.</exception>
        private void DispatchDialBackAssist(Packet packet, Wire request)
        {
            if ((packet.Sender.Capabilities & DHTCapabilities.Traversal) == 0)
            {
                throw new InvalidDataException("Only Traversal nodes may delegate dial-backs.");
            }
            var delegation = TraversalMessage.ReadDialBackAssistRequest(request);
            var owner = delegation.Owner;
            var target = delegation.TargetAddress;
            var expiresAt = delegation.ExpiresAt;
            var isIndependentOwner = owner.NodeId != NodeId && _context.HasRequiredWork(owner) && owner.NodeId != packet.Sender.NodeId;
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

        /// <summary>Accepts a helper's dial-back probe for a pending local job; the response body stays empty.</summary>
        /// <param name="packet">The authenticated probe.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <exception cref="InvalidDataException">The probe does not match a pending job.</exception>
        private void DispatchProbe(Packet packet, DHTTransport transport)
        {
            using var reader = new Wire(packet.Body);
            var probe = ProbeMessage.ReadRequest(reader);
            lock (_context.Gate)
            {
                var isKnownJob = _dialBacks.TryGetValue(Crypto.Hex(probe.Nonce.Span), out var job);
                var isFromHelper = isKnownJob && job.HelperId == packet.Sender.NodeId && job.Transport == transport;
                var isPendingProbe = isFromHelper && probe.PortIndex < job.Ports.Count && job.ExpiresAt > DateTimeOffset.UtcNow;
                if (!isPendingProbe)
                {
                    throw new InvalidDataException("The probe does not match a pending dial-back.");
                }
                job.Success.TrySetResult(probe.PortIndex);
            }
        }

        /// <summary>Announces local publications soon after the local contact changed, so provider indexes hold the new contact.</summary>
        /// <returns>Completion after the announcement.</returns>
        private async Task AnnounceContactAsync()
        {
            try
            {
                await Task.Delay(ContactAnnouncementDelay, _context.Lifetime).ConfigureAwait(false);
                await ReannounceLocalRecordsAsync(false, _context.Lifetime).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_context.Lifetime.IsCancellationRequested)
            {
            }
            catch (Exception exception)
            {
                _context.Log(LogLevel.Warning, "Contact change announcement failed: ", exception);
            }
        }

        /// <summary>Gets every pending reachability and contact task for shutdown draining.</summary>
        /// <returns>The pending tasks.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        private List<Task> ReachabilityWorkLocked()
        {
            var work = new List<Task>(_probeWork) { _reachabilityWork, _contactAnnouncement };
            work.AddRange(_peers.VerificationWorkLocked());
            return work;
        }

        /// <summary>Tracks one pending dial-back requested by this node.</summary>
        private sealed class DialBackJob
        {
            /// <summary>Gets the helper expected to send the probe.</summary>
            internal string HelperId { get; }
            /// <summary>Gets the transport being verified.</summary>
            internal DHTTransport Transport { get; }
            /// <summary>Gets the observed address being verified.</summary>
            internal IPAddress Address { get; }
            /// <summary>Gets the candidate ports.</summary>
            internal IReadOnlyList<int> Ports { get; }
            /// <summary>Gets the job expiry.</summary>
            internal DateTimeOffset ExpiresAt { get; }
            /// <summary>Gets the signal carrying the index of the first port that a probe reached.</summary>
            internal TaskCompletionSource<int> Success { get; } = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);

            /// <summary>Creates a pending job.</summary>
            /// <param name="helperId">The expected helper.</param>
            /// <param name="transport">The transport.</param>
            /// <param name="address">The observed address.</param>
            /// <param name="ports">The candidate ports.</param>
            /// <param name="expiresAt">The expiry.</param>
            internal DialBackJob(string helperId, DHTTransport transport, IPAddress address, IReadOnlyList<int> ports, DateTimeOffset expiresAt)
            {
                HelperId = helperId;
                Transport = transport;
                Address = address;
                Ports = ports;
                ExpiresAt = expiresAt;
            }
        }
    }
}
