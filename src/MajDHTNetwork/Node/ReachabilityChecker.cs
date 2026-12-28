using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Verifies this node's public reachability through dial-backs that Traversal nodes arrange with independent helpers.</summary>
    internal sealed class ReachabilityChecker
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The owned socket listeners and exchange implementation.</summary>
        private readonly SocketTransport _transport;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The sessions this node keeps with Traversal nodes and Forwarders.</summary>
        private readonly AssistantSessionTable _sessions;
        /// <summary>The pinned requests to Traversal nodes and Forwarders.</summary>
        private readonly AssistantRequester _requester;
        /// <summary>The pending local dial-back jobs keyed by their hexadecimal nonce.</summary>
        private readonly Dictionary<string, DialBackJob> _dialBacks = new Dictionary<string, DialBackJob>();
        /// <summary>The running reachability check.</summary>
        private Task _reachabilityWork = Task.CompletedTask;
        /// <summary>Whether another reachability check was requested while one was running.</summary>
        private bool _reachabilityRerun;
        /// <summary>The start of the most recent reachability check.</summary>
        private DateTimeOffset _lastReachabilityCheck = DateTimeOffset.MinValue;
        /// <summary>Gets the running or last reachability check.</summary>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal Task WorkLocked => _reachabilityWork;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="sessions">The sessions this node keeps with Traversal nodes and Forwarders.</param>
        /// <param name="requester">The pinned requests to Traversal nodes and Forwarders.</param>
        internal ReachabilityChecker(PeerLink link, AssistantSessionTable sessions, AssistantRequester requester)
        {
            _context = link.Context;
            _transport = link.Transport;
            _contact = link.Contact;
            _sessions = sessions;
            _requester = requester;
        }

        /// <summary>Checks whether the reachability check interval has passed since the most recent check started.</summary>
        /// <returns>Whether another check is due.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal bool IsCheckDueLocked()
        {
            return _lastReachabilityCheck + _context.Options.ReachabilityCheckInterval <= DateTimeOffset.UtcNow;
        }

        /// <summary>Starts a reachability check, or schedules another pass when one is already running.</summary>
        internal void TriggerReachabilityCheck()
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

        /// <summary>Accepts a helper's dial-back probe for a pending local job; the response body stays empty.</summary>
        /// <param name="packet">The authenticated probe.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <exception cref="InvalidDataException">The probe does not match a pending job.</exception>
        internal void DispatchProbe(Packet packet, DHTTransport transport)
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
                            if (!_requester.SupportsAssistantTransport(traversal, transport))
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
            var endpoint = _requester.AssistantEndpoint(traversal, transport) ?? throw new IOException("The Traversal node has no endpoint for this transport.");
            var localPort = _transport.PortFor(transport, endpoint.AddressFamily);
            if (localPort == 0)
            {
                throw new IOException("This node has no listener for the transport being verified.");
            }
            using var body = new Wire();
            TraversalMessage.WriteDialBackRequest(body, new[] { localPort });
            var response = await _requester.RequestAssistantAsync(traversal, Operation.Traversal, transport, body.WrittenMemory, cancellationToken).ConfigureAwait(false);
            DialBackJob job;
            string id;
            using (var arrangementBody = response.Body)
            using (var reader = new Wire(arrangementBody.Bytes))
            {
                var arrangement = TraversalMessage.ReadDialBackResponse(reader);
                var helper = arrangement.HelperId;
                var expiresAt = arrangement.ExpiresAt;
                if (helper == _context.NodeId || helper == traversal.NodeId || expiresAt > DateTimeOffset.UtcNow.AddMinutes(2))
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
    }
}
