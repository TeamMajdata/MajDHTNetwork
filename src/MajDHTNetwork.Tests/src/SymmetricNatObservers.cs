#nullable enable

using System;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace MajDHTNetwork.Tests
{
    /// <summary>
    /// Two Traversal nodes that see one provider through a simulated endpoint-dependent NAT: each observes the provider at the
    /// same address but at its own mapped port, and nothing answers at either port. Every other node is observed at its real
    /// source. The provider reaches the second observer over IPv6 loopback, so the two count as distinct networks.
    /// </summary>
    internal sealed class SymmetricNatObservers : IAsyncDisposable
    {
        /// <summary>Holds the port the introducer observes, so that no other socket can answer there.</summary>
        private readonly Socket _introducerMapping;
        /// <summary>Holds the port the second observer observes, so that no other socket can answer there.</summary>
        private readonly Socket _witnessMapping;
        /// <summary>The IPv4 Traversal node that introduces downloaders to the provider.</summary>
        private readonly TranslatingTraversalNode _introducer;
        /// <summary>The IPv6 Traversal node that only observes the provider.</summary>
        private readonly TranslatingTraversalNode _witness;

        /// <summary>Gets the Traversal node that introduces downloaders to the provider.</summary>
        internal DHTPeer Introducer => _introducer.PeerAt(_introducer.Endpoint);

        /// <summary>Binds both Traversal nodes and reserves the mapped ports.</summary>
        /// <param name="provider">The provider's real IPv4 listener.</param>
        /// <param name="transport">The only transport.</param>
        private SymmetricNatObservers(IPEndPoint provider, DHTTransport transport)
        {
            _introducerMapping = Reserve(transport);
            _witnessMapping = Reserve(transport);
            _introducer = new TranslatingTraversalNode(IPAddress.Loopback, (requester, endpoint) => endpoint, transport,
                source => source.Equals(provider) ? (IPEndPoint)_introducerMapping.LocalEndPoint! : source);
            _witness = new TranslatingTraversalNode(IPAddress.IPv6Loopback, (requester, endpoint) => endpoint, transport,
                source => (IPEndPoint)_witnessMapping.LocalEndPoint!);
        }

        /// <summary>Registers a provider with both observers and waits until it signs the endpoint-dependent mapping into its contact.</summary>
        /// <param name="provider">The running provider, listening on IPv4 and IPv6 loopback.</param>
        /// <param name="transport">The only transport.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>The running observers.</returns>
        /// <exception cref="OperationCanceledException">The deadline expired first.</exception>
        internal static async Task<SymmetricNatObservers> StartAsync(MajDHTNode provider, DHTTransport transport, CancellationToken token)
        {
            var listener = provider.LocalPeer.Endpoints.First(endpoint => endpoint.Address.Equals(IPAddress.Loopback));
            var observers = new SymmetricNatObservers(new IPEndPoint(IPAddress.Loopback, listener.Port(transport)), transport);
            try
            {
                await provider.RegisterTraversalAsync(observers.Introducer, token);
                await provider.RegisterTraversalAsync(observers._witness.PeerAt(observers._witness.Endpoint), token);
                while (!provider.LocalContact.HasEndpointDependentMapping || provider.LocalContact.Hints.Count == 0)
                {
                    await Task.Delay(20, token);
                }
                return observers;
            }
            catch
            {
                await observers.DisposeAsync();
                throw;
            }
        }

        /// <summary>Stops both Traversal nodes and releases the mapped ports.</summary>
        /// <returns>Completion after both transports drained.</returns>
        public async ValueTask DisposeAsync()
        {
            await _introducer.DisposeAsync();
            await _witness.DisposeAsync();
            _introducerMapping.Dispose();
            _witnessMapping.Dispose();
        }

        /// <summary>Binds a socket that never answers.</summary>
        /// <param name="transport">The transport whose port is reserved.</param>
        /// <returns>The bound socket.</returns>
        private static Socket Reserve(DHTTransport transport)
        {
            var isTcp = transport == DHTTransport.Tcp;
            var socket = new Socket(AddressFamily.InterNetwork, isTcp ? SocketType.Stream : SocketType.Dgram, isTcp ? ProtocolType.Tcp : ProtocolType.Udp);
            socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            return socket;
        }
    }
}
