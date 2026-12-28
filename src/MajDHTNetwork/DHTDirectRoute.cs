using System;
using System.Net;
using System.Net.Sockets;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>One direct attempt: a remote endpoint and the transport used to reach it.</summary>
    public sealed class DHTDirectRoute
    {
        /// <summary>The owned remote endpoint.</summary>
        private readonly IPEndPoint _endpoint;

        /// <summary>Gets a copy of the remote endpoint.</summary>
        public IPEndPoint Endpoint => NetworkScope.CopyEndpoint(_endpoint);
        /// <summary>Gets the owned endpoint for socket operations.</summary>
        internal IPEndPoint NetworkEndpoint => _endpoint;
        /// <summary>Gets the transport.</summary>
        public DHTTransport Transport { get; }

        /// <summary>Creates a direct attempt.</summary>
        /// <param name="endpoint">The unicast remote endpoint with a non-zero port; it is copied.</param>
        /// <param name="transport">The transport.</param>
        /// <exception cref="ArgumentException">The endpoint or transport is invalid.</exception>
        public DHTDirectRoute(IPEndPoint endpoint, DHTTransport transport)
        {
            var isSupportedTransport = transport == DHTTransport.Tcp || transport == DHTTransport.Udp;
            if (endpoint == null || !IsRoutable(endpoint) || !isSupportedTransport)
            {
                throw new ArgumentException("A direct route needs a unicast endpoint, a non-zero port and a TCP or UDP transport.");
            }
            _endpoint = NetworkScope.CopyEndpoint(endpoint);
            Transport = transport;
        }

        /// <summary>Checks whether an endpoint can be the target of a direct attempt.</summary>
        /// <param name="endpoint">The remote endpoint.</param>
        /// <returns>Whether the endpoint has a non-zero port and a unicast IPv4 or IPv6 address.</returns>
        private static bool IsRoutable(IPEndPoint endpoint)
        {
            var hasValidPort = endpoint.Port >= 1 && endpoint.Port <= 65535;
            var isInternetFamily = endpoint.AddressFamily == AddressFamily.InterNetwork || endpoint.AddressFamily == AddressFamily.InterNetworkV6;
            return hasValidPort && NetworkScope.IsUnicast(endpoint.Address) && isInternetFamily;
        }
    }
}
