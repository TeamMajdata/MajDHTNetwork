using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Negotiates direct paths to peers through a common Traversal node.</summary>
    internal sealed class PunchCoordinator
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The pinned requests to Traversal nodes and Forwarders.</summary>
        private readonly AssistantRequester _requester;
        /// <summary>The registrations with Traversal nodes and Forwarders.</summary>
        private readonly AssistantClient _assistants;
        /// <summary>The active direct introductions.</summary>
        private readonly PunchSessions _punches;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="requester">The pinned requests to Traversal nodes and Forwarders.</param>
        /// <param name="assistants">The registrations with Traversal nodes and Forwarders.</param>
        /// <param name="punches">The active direct introductions.</param>
        internal PunchCoordinator(NodeContext context, AssistantRequester requester, AssistantClient assistants, PunchSessions punches)
        {
            _context = context;
            _requester = requester;
            _assistants = assistants;
            _punches = punches;
        }

        /// <inheritdoc cref="MajDHTNode.TryPunchAsync(DHTPeer, DHTPeer, DHTTransport, CancellationToken)" />
        internal async Task<bool> TryPunchAsync(DHTPeer peer, DHTPeer traversal, DHTTransport transport, CancellationToken cancellationToken)
        {
            if (peer == null)
            {
                throw new ArgumentNullException(nameof(peer));
            }
            _requester.ValidateAssistant(traversal, DHTCapabilities.Traversal);
            if (peer.IsExpired || peer.NodeId == _context.NodeId || peer.NodeId == traversal.NodeId)
            {
                throw new ArgumentException("An unexpired distinct remote peer is required.", nameof(peer));
            }
            if (transport != DHTTransport.Tcp && transport != DHTTransport.Udp)
            {
                throw new ArgumentException("A TCP or UDP transport is required.", nameof(transport));
            }
            using var cancellation = _context.OperationCancellation(cancellationToken);
            if (!_context.Options.EnableNatTraversal || !_requester.MaySupportTransport(peer, transport) || !_requester.SupportsAssistantTransport(traversal, transport))
            {
                return false;
            }
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation.Token);
            timeout.CancelAfter(_context.Options.NatTraversalTimeout);
            try
            {
                // The introduction needs only this mapping's current lease, so punching through a Traversal node this node keeps
                // no session with takes none of the bounded session slots.
                await _assistants.RegisterTraversalTransportAsync(traversal, transport, false, timeout.Token).ConfigureAwait(false);
                using var body = new Wire();
                TraversalMessage.WriteIntroduceRequest(body, peer.NodeId);
                var response = await _requester.RequestAssistantAsync(traversal, Operation.Traversal, transport, body.WrittenMemory, timeout.Token).ConfigureAwait(false);
                using var introduction = response.Body;
                using var reader = new Wire(introduction.Bytes);
                var invitation = _punches.ToPunchInvitation(TraversalMessage.ReadIntroduceResponse(reader), transport);
                if (invitation.Peer.NodeId != peer.NodeId)
                {
                    throw new InvalidDataException("The traversal target was substituted.");
                }
                var session = _punches.StartPunchSession(invitation, timeout.Token);
                var succeeded = await session.Work.ConfigureAwait(false);
                cancellation.Token.ThrowIfCancellationRequested();
                return succeeded;
            }
            catch (OperationCanceledException)
            {
                cancellation.Token.ThrowIfCancellationRequested();
                _context.Log(LogLevel.Debug, "Direct NAT traversal timed out.");
                return false;
            }
            catch (Exception exception) when (PeerExchange.IsPeerFailure(exception))
            {
                cancellation.Token.ThrowIfCancellationRequested();
                _context.Log(LogLevel.Debug, "Direct NAT traversal failed: ", exception);
                return false;
            }
        }
    }
}
