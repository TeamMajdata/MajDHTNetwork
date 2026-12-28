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
    /// A Traversal node that sees one provider through a simulated endpoint-dependent NAT: it observes the provider at a mapped
    /// port where nothing answers, and every other node at its real source.
    /// </summary>
    internal sealed class SymmetricNatObserver : IAsyncDisposable
    {
        /// <summary>Holds the port the introducer observes, so that no other socket can answer there.</summary>
        private readonly Socket _mapping;
        /// <summary>The Traversal node that introduces downloaders to the provider.</summary>
        private readonly TranslatingTraversalNode _introducer;

        /// <summary>Gets the Traversal node that introduces downloaders to the provider.</summary>
        internal DHTPeer Introducer => _introducer.PeerAt(_introducer.Endpoint);

        /// <summary>Binds the Traversal node and reserves the mapped port.</summary>
        /// <param name="provider">The provider's real listener.</param>
        /// <param name="transport">The only transport.</param>
        private SymmetricNatObserver(IPEndPoint provider, DHTTransport transport)
        {
            var isTcp = transport == DHTTransport.Tcp;
            _mapping = new Socket(AddressFamily.InterNetwork, isTcp ? SocketType.Stream : SocketType.Dgram, isTcp ? ProtocolType.Tcp : ProtocolType.Udp);
            _mapping.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            _introducer = new TranslatingTraversalNode(IPAddress.Loopback, (requester, endpoint) => endpoint, transport,
                source => source.Equals(provider) ? (IPEndPoint)_mapping.LocalEndPoint! : source);
        }

        /// <summary>Registers a provider with the observer and waits until its contact names the observer as a hint.</summary>
        /// <param name="provider">The running provider.</param>
        /// <param name="transport">The only transport.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>The running observer.</returns>
        /// <exception cref="OperationCanceledException">The deadline expired first.</exception>
        internal static async Task<SymmetricNatObserver> StartAsync(MajDHTNode provider, DHTTransport transport, CancellationToken token)
        {
            var listener = provider.LocalPeer.Endpoints.First(endpoint => endpoint.Address.Equals(IPAddress.Loopback));
            var observer = new SymmetricNatObserver(new IPEndPoint(IPAddress.Loopback, listener.Port(transport)), transport);
            try
            {
                await provider.RegisterTraversalAsync(observer.Introducer, token);
                while (provider.LocalContact.Hints.Count == 0)
                {
                    await Task.Delay(20, token);
                }
                return observer;
            }
            catch
            {
                await observer.DisposeAsync();
                throw;
            }
        }

        /// <summary>Stops the Traversal node and releases the mapped port.</summary>
        /// <returns>Completion after the transport drained.</returns>
        public async ValueTask DisposeAsync()
        {
            await _introducer.DisposeAsync();
            _mapping.Dispose();
        }
    }
}
