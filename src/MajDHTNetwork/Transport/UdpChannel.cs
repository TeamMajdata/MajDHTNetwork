using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Transport
{
    /// <summary>Owns one bound UDP socket, its send serialization, its receive loop and the loop's reusable receive buffer.</summary>
    internal sealed class UdpChannel
    {
        /// <summary>The largest UDP payload a socket can deliver, so oversized datagrams are received and dropped rather than failed.</summary>
        private const int MaxUdpPayload = 65536;
        /// <summary>Gets the owned bound socket.</summary>
        internal UdpClient Client { get; }
        /// <summary>Gets the immutable bound local endpoint.</summary>
        internal IPEndPoint Endpoint { get; }
        /// <summary>Gets whether the socket is a configured listener rather than an outbound-only fallback.</summary>
        internal bool Listening { get; }
        /// <summary>Gets the serialization of sends on this socket.</summary>
        internal SemaphoreSlim Send { get; } = new SemaphoreSlim(1, 1);
        /// <summary>Gets the receive buffer owned by the single receive loop, holding one datagram until the next receive.</summary>
        internal byte[] ReceiveBuffer { get; } = new byte[MaxUdpPayload];
        /// <summary>Gets the receive buffer as the segment that the socket fills.</summary>
        internal ArraySegment<byte> ReceiveSegment { get; }
        /// <summary>Gets the wildcard endpoint of the socket's address family that a receive accepts datagrams from.</summary>
        internal EndPoint AnySource { get; }
        /// <summary>Gets or sets whether the receive loop has started.</summary>
        internal bool Running { get; set; }
        /// <summary>Gets or sets the receive loop task.</summary>
        internal Task Loop { get; set; } = Task.CompletedTask;

        /// <summary>Takes ownership of a bound socket.</summary>
        /// <param name="client">The bound socket.</param>
        /// <param name="endpoint">The bound local endpoint.</param>
        /// <param name="listening">Whether the socket accepts inbound requests.</param>
        internal UdpChannel(UdpClient client, IPEndPoint endpoint, bool listening)
        {
            Client = client;
            Endpoint = endpoint;
            Listening = listening;
            ReceiveSegment = new ArraySegment<byte>(ReceiveBuffer);
            AnySource = new IPEndPoint(endpoint.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        }
    }
}
