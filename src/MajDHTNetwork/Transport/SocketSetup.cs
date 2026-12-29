using System;
using System.Net.Sockets;

#nullable enable

namespace MajDHTNetwork.Transport
{
    /// <summary>Configures unbound sockets consistently for listeners and outbound connections.</summary>
    internal static class SocketSetup
    {
        /// <summary>Keeps IPv6 sockets IPv6-only so that separate IPv4 and IPv6 listeners can share a port number.</summary>
        /// <param name="socket">The unbound socket.</param>
        internal static void DisableDualMode(Socket socket)
        {
            if (socket.AddressFamily == AddressFamily.InterNetworkV6)
            {
                socket.DualMode = false;
            }
        }

        /// <summary>
        /// Lets a UDP socket send the largest protocol datagram. Some systems, such as macOS with 9,216 bytes, reject datagrams
        /// above a small default send buffer; larger defaults are kept.
        /// </summary>
        /// <param name="socket">The unbound UDP socket.</param>
        /// <exception cref="SocketException">The send buffer cannot be read or enlarged.</exception>
        internal static void EnsureDatagramSendBuffer(Socket socket)
        {
            if (socket.SendBufferSize < UdpCookies.MaxDatagram)
            {
                socket.SendBufferSize = UdpCookies.MaxDatagram;
            }
        }

        /// <summary>Enables a TCP listener and its active-open sockets to share a local endpoint.</summary>
        /// <param name="socket">The unbound TCP socket.</param>
        /// <exception cref="SocketException">The platform rejects endpoint reuse.</exception>
        internal static void ConfigureReusableTcp(Socket socket)
        {
            socket.ExclusiveAddressUse = false;
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        }

        /// <summary>
        /// Closes a TCP connection by resetting it, so that the system does not keep its pair of endpoints busy afterwards. The
        /// peer may lose what it has not read yet.
        /// </summary>
        /// <param name="client">The client that owns the socket and may have been disposed already; the caller disposes it.</param>
        internal static void Reset(TcpClient client)
        {
            try
            {
                var socket = client.Client;
                if (socket != null)
                {
                    socket.LingerState = new LingerOption(true, 0);
                    // The system sends a reset only once, and a peer that missed it would wait for responses in vain. It has a
                    // second chance to notice when the end of the stream is announced first.
                    socket.Shutdown(SocketShutdown.Send);
                    socket.Dispose();
                }
            }
            catch (Exception exception) when (exception is SocketException || exception is ObjectDisposedException)
            {
                // The connection has ended already or was never established.
            }
        }
    }
}
