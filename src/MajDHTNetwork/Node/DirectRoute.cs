using System;
using System.Net;
using System.Threading;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// An authenticated punched route to a peer: the endpoint that answered, its retention deadline and the state of the
    /// keepalive that holds the NAT mappings along it open.
    /// </summary>
    internal sealed class DirectRoute
    {
        /// <summary>The time of the latest successful exchange over the route, in UTC ticks.</summary>
        private long _lastActivity;

        /// <summary>Gets the authenticated peer contact that keepalive requests are sealed to.</summary>
        internal DHTContact Peer { get; }
        /// <summary>Gets the privately owned endpoint of the route.</summary>
        internal IPEndPoint Endpoint { get; }
        /// <summary>Gets the retention deadline, bounded by the peer's contact lease.</summary>
        internal DateTimeOffset ExpiresAt { get; }
        /// <summary>Gets the time of the latest successful exchange over the route.</summary>
        internal DateTimeOffset LastActivity => new DateTimeOffset(Interlocked.Read(ref _lastActivity), TimeSpan.Zero);
        /// <summary>Gets or sets whether a keepalive is in flight; guarded by the node state lock.</summary>
        internal bool KeepAliveInFlight { get; set; }
        /// <summary>Gets or sets when the latest answered keepalive was sent; guarded by the node state lock.</summary>
        internal DateTimeOffset LastKeepAlive { get; set; }
        /// <summary>Gets or sets the consecutive failed keepalives that reached the network; guarded by the node state lock.</summary>
        internal int KeepAliveFailures { get; set; }

        /// <summary>Creates a route that has just been authenticated by a punch.</summary>
        /// <param name="peer">The authenticated peer contact.</param>
        /// <param name="endpoint">The privately owned endpoint.</param>
        /// <param name="expiresAt">The retention deadline.</param>
        internal DirectRoute(DHTContact peer, IPEndPoint endpoint, DateTimeOffset expiresAt)
        {
            Peer = peer;
            Endpoint = endpoint;
            ExpiresAt = expiresAt;
            _lastActivity = DateTimeOffset.UtcNow.UtcTicks;
        }

        /// <summary>Records a successful exchange, which refreshed the NAT state along the route.</summary>
        internal void MarkActive()
        {
            Interlocked.Exchange(ref _lastActivity, DateTimeOffset.UtcNow.UtcTicks);
        }
    }
}
