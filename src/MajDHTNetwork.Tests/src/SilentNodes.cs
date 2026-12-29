#nullable enable

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

namespace MajDHTNetwork.Tests
{
    /// <summary>Nodes that accept connections but never answer.</summary>
    internal sealed class SilentNodes : IDisposable
    {
        /// <summary>The listeners of the nodes.</summary>
        private readonly List<TcpListener> _listeners = new List<TcpListener>();
        /// <summary>The nodes at the endpoints of their listeners.</summary>
        private readonly List<DHTPeer> _peers = new List<DHTPeer>();

        /// <summary>Gets the nodes.</summary>
        internal IReadOnlyList<DHTPeer> Peers => _peers;
        /// <summary>Gets the number of nodes to which anybody connected.</summary>
        internal int AskedCount => _listeners.FindAll(listener => listener.Pending()).Count;

        /// <summary>Starts the listeners.</summary>
        /// <param name="count">The number of nodes.</param>
        internal SilentNodes(int count)
        {
            for (var index = 0; index < count; index++)
            {
                var listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                _listeners.Add(listener);
                _peers.Add(DHTPeer.Create(new DHTIdentity(), IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port, 0));
            }
        }

        /// <summary>Stops the listeners.</summary>
        public void Dispose()
        {
            _listeners.ForEach(listener => listener.Stop());
        }
    }
}
