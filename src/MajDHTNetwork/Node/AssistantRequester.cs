using System;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Selects reachable endpoints of Traversal nodes and Forwarders and sends them pinned, authenticated requests.</summary>
    internal sealed class AssistantRequester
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

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        internal AssistantRequester(PeerLink link, PeerDirectory peers)
        {
            _context = link.Context;
            _transport = link.Transport;
            _contact = link.Contact;
            _exchange = link.Exchange;
            _peers = peers;
        }

        /// <summary>Validates a Traversal node or Forwarder before this node asks it for assistance.</summary>
        /// <param name="assistant">The assisting peer.</param>
        /// <param name="capability">The capability the assistant must advertise.</param>
        /// <exception cref="ArgumentException">The peer is absent, expired, local, lacks the capability or has no observed endpoint.</exception>
        internal void ValidateAssistant(DHTPeer assistant, DHTCapabilities capability)
        {
            if (assistant == null || !IsUsableAssistant(assistant, capability))
            {
                throw new ArgumentException("An unexpired remote " + capability + " node with an observed endpoint is required.", nameof(assistant));
            }
        }

        /// <summary>Checks whether an assistant was observed at an endpoint that a local listener of the same family can reach.</summary>
        /// <param name="assistant">The assisting peer.</param>
        /// <param name="transport">The transport to check.</param>
        /// <returns>Whether both ends support the transport in a common address family.</returns>
        internal bool SupportsAssistantTransport(DHTPeer assistant, DHTTransport transport)
        {
            return AssistantEndpoint(assistant, transport) != null;
        }

        /// <summary>Selects an assistant's observed endpoint whose address family has a local listener for the transport.</summary>
        /// <param name="assistant">The assisting peer.</param>
        /// <param name="transport">The transport to use.</param>
        /// <returns>The remote endpoint, or null when no common address family exists.</returns>
        internal IPEndPoint? AssistantEndpoint(DHTPeer assistant, DHTTransport transport)
        {
            for (var index = assistant.Endpoints.Count - 1; index >= 0; index--)
            {
                var endpoint = assistant.Endpoints[index];
                var port = endpoint.Port(transport);
                if (port != 0 && _transport.PortFor(transport, endpoint.NetworkAddress.AddressFamily) != 0)
                {
                    return new IPEndPoint(endpoint.NetworkAddress, port);
                }
            }
            return null;
        }

        /// <summary>Checks whether a punch target may listen on a transport; a peer without observed endpoints leaves the decision to the Traversal node.</summary>
        /// <param name="peer">The punch target.</param>
        /// <param name="transport">The transport to check.</param>
        /// <returns>Whether this node listens on the transport and the target does not rule it out.</returns>
        internal bool MaySupportTransport(DHTPeer peer, DHTTransport transport)
        {
            if (!HasListener(transport))
            {
                return false;
            }
            if (peer.Endpoints.Count == 0)
            {
                return true;
            }
            foreach (var endpoint in peer.Endpoints)
            {
                if (endpoint.Port(transport) != 0)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Performs a pinned, authenticated RPC to an assistant without forwarding or recursive traversal.</summary>
        /// <param name="assistant">The Traversal node or Forwarder.</param>
        /// <param name="operation">The Traversal or Forward operation.</param>
        /// <param name="transport">The mapping being observed.</param>
        /// <param name="body">The operation arguments.</param>
        /// <param name="cancellationToken">The operation lifetime.</param>
        /// <returns>
        /// The refreshed assistant contact, the decoded response body, which the caller releases by disposing it, and the assistant
        /// endpoint that was used.
        /// </returns>
        /// <exception cref="IOException">No common address family exists or the assistant rejected the request.</exception>
        internal async Task<(DHTContact Peer, OwnedMemory Body, IPEndPoint Endpoint)> RequestAssistantAsync(DHTPeer assistant, Operation operation,
            DHTTransport transport, ReadOnlyMemory<byte> body, CancellationToken cancellationToken)
        {
            if (assistant.IsExpired)
            {
                throw new IOException("The assistant contact has expired.");
            }
            var endpoint = AssistantEndpoint(assistant, transport) ?? throw new IOException("The assistant has no endpoint in a listened address family.");
            var packet = new Packet(_contact.LocalContact, Crypto.Random(16), (byte)operation, body);
            var result = await _exchange.ExchangeCountedAsync(assistant, transport, endpoint, packet.Seal(_context.Identity, assistant.Contact), cancellationToken).ConfigureAwait(false);
            var response = _exchange.AuthenticateResponse(result, assistant.Contact, packet);
            try
            {
                _peers.ObservePeer(response.Packet.Sender, DHTEndpoint.Observed(transport, endpoint));
            }
            catch
            {
                response.Dispose();
                throw;
            }
            return (response.Packet.Sender, PeerExchange.TakeResponseBody(response), endpoint);
        }

        /// <summary>Checks whether a peer can assist this node with one capability.</summary>
        /// <param name="assistant">The assisting peer.</param>
        /// <param name="capability">The capability the assistant must advertise.</param>
        /// <returns>Whether the peer is unexpired, remote, advertises the capability and has an observed endpoint.</returns>
        private bool IsUsableAssistant(DHTPeer assistant, DHTCapabilities capability)
        {
            var isLiveRemote = !assistant.IsExpired && assistant.NodeId != _context.NodeId;
            var hasCapability = (assistant.Capabilities & capability) != 0;
            return isLiveRemote && hasCapability && assistant.Endpoints.Count != 0;
        }

        /// <summary>Checks whether this node listens on a transport in any address family.</summary>
        /// <param name="transport">The transport.</param>
        /// <returns>Whether a listener exists.</returns>
        private bool HasListener(DHTTransport transport)
        {
            foreach (var address in _context.Options.ListenAddresses)
            {
                if (_transport.PortFor(transport, address.AddressFamily) != 0)
                {
                    return true;
                }
            }
            return false;
        }
    }
}
