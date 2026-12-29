using Microsoft.Extensions.Logging.Abstractions;
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Transport;
using Xunit;

#nullable enable

namespace MajDHTNetwork.Tests
{
    /// <summary>Exercises eviction and replacement in the bounded TCP session cache over loopback sockets.</summary>
    public sealed class TcpSessionCacheTests
    {
        /// <summary>Evicts the least recently used idle session when the cache is full.</summary>
        /// <returns>Completion after the evicted endpoint received a new session.</returns>
        [Fact]
        public async Task FullCacheEvictsTheOldestIdleSession()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            using var shutdown = new CancellationTokenSource();
            using var first = StartListener();
            using var second = StartListener();
            using var third = StartListener();
            var context = CreateContext(2, shutdown.Token);
            var cache = CreateCache(context);

            var oldest = await ConnectAsync(cache, first, deadline.Token);
            var newer = await ConnectAsync(cache, second, deadline.Token);
            var added = await ConnectAsync(cache, third, deadline.Token);

            Assert.True(oldest.IsClosed);
            Assert.False(newer.IsClosed);
            Assert.False(added.IsClosed);
            Assert.Same(newer, cache.GetOrConnect(newer.Endpoint, null, TimeSpan.FromSeconds(5)));

            shutdown.Cancel();
            cache.StopAll();
            await context.Tasks.DrainAsync().WaitAsync(deadline.Token);
        }

        /// <summary>Refuses new sessions while every retained session is still connecting, because none of them is idle.</summary>
        /// <returns>Completion after the pending session was drained.</returns>
        [Fact]
        public async Task BusyCacheRefusesNewSessions()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            using var shutdown = new CancellationTokenSource();
            using var listener = StartListener();
            var context = CreateContext(1, shutdown.Token);
            var cache = CreateCache(context);
            var session = await ConnectAsync(cache, listener, deadline.Token);
            using var exchange = new CancellationTokenSource();
            var pending = session.ExchangeAsync(new byte[] { 1 }, exchange.Token);

            Assert.Throws<IOException>(() => cache.GetOrConnect(new IPEndPoint(IPAddress.Loopback, 9), null, TimeSpan.FromSeconds(5)));

            exchange.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
            cache.StopAll();
            await context.Tasks.DrainAsync().WaitAsync(deadline.Token);
        }

        /// <summary>Keeps another live connection to the same endpoint reachable after the preferred one closes.</summary>
        /// <returns>Completion after the replacement was found and drained.</returns>
        [Fact]
        public async Task ClosedSessionIsReplacedByAnotherLiveConnection()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            using var shutdown = new CancellationTokenSource();
            using var listener = StartListener();
            var context = CreateContext(4, shutdown.Token);
            var cache = CreateCache(context);
            var endpoint = new IPEndPoint(IPAddress.Loopback, 65000);
            using var firstPeer = await AcceptAsync(cache, listener, endpoint, deadline.Token);
            using var secondPeer = await AcceptAsync(cache, listener, endpoint, deadline.Token);
            var preferred = cache.GetOrConnect(endpoint, null, TimeSpan.FromSeconds(5));

            preferred.Stop();
            cache.Remove(preferred);
            var replacement = cache.GetOrConnect(endpoint, null, TimeSpan.FromSeconds(5));

            Assert.NotSame(preferred, replacement);
            Assert.True(replacement.IsConnected);
            Assert.False(replacement.IsClosed);

            cache.StopAll();
            await context.Tasks.DrainAsync().WaitAsync(deadline.Token);
        }

        /// <summary>
        /// Abandons a connection attempt when its only request is cancelled, but continues it while another request waits.
        /// </summary>
        /// <returns>Completion after the waiting request was sent as the first one.</returns>
        [Fact]
        public async Task CancelledRequestLeavesTheConnectionAttemptToWaitingRequests()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            using var shutdown = new CancellationTokenSource();
            using var listener = StartListener();
            var context = CreateContext(4, shutdown.Token);
            var cache = CreateCache(context);
            var endpoint = (IPEndPoint)listener.LocalEndpoint;
            // The attempts do not begin before RunAsync, so every request below is made while its session is connecting.
            var abandoned = new TcpSession(cache, 1, new TcpClient(AddressFamily.InterNetwork), endpoint, false, TimeSpan.FromSeconds(5));
            var shared = new TcpSession(cache, 2, new TcpClient(AddressFamily.InterNetwork), endpoint, false, TimeSpan.FromSeconds(5));
            using var cancellation = new CancellationTokenSource();
            var only = abandoned.ExchangeAsync(new byte[] { 1 }, cancellation.Token);
            var first = shared.ExchangeAsync(new byte[] { 2 }, cancellation.Token);
            var waiting = shared.ExchangeAsync(new byte[] { 3 }, deadline.Token);

            cancellation.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => only);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);

            Assert.True(abandoned.IsClosed);
            Assert.False(shared.IsClosed);
            context.Tasks.Track(shared.RunAsync());
            using var peer = await listener.AcceptTcpClientAsync(deadline.Token);
            var frame = new byte[5];
            await peer.GetStream().ReadExactlyAsync(frame, deadline.Token);
            Assert.Equal(new byte[] { 0, 0, 0, 1, 3 }, frame);

            shared.Stop();
            await Assert.ThrowsAnyAsync<IOException>(() => waiting);
            await context.Tasks.DrainAsync().WaitAsync(deadline.Token);
        }

        /// <summary>
        /// Gives the peer the whole request timeout from the moment a request was sent, so a request that is cancelled after
        /// waiting longer than that for its turn does not close the connection.
        /// </summary>
        /// <returns>Completion after the request behind the cancelled one was sent.</returns>
        [Fact]
        public async Task WaitingForTheConnectionDoesNotCountAsSilenceOfThePeer()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            using var shutdown = new CancellationTokenSource();
            using var listener = StartListener();
            var options = new DHTNodeOptions { RequestTimeout = TimeSpan.FromSeconds(1) };
            var context = new SocketTransportContext(options, NullLogger.Instance, shutdown.Token);
            var cache = CreateCache(context);
            var session = await ConnectAsync(cache, listener, deadline.Token);
            using var peer = await listener.AcceptTcpClientAsync(deadline.Token);
            var stream = peer.GetStream();
            using var cancellation = new CancellationTokenSource();
            var slow = session.ExchangeAsync(new byte[] { 1 }, deadline.Token);
            var cancelled = session.ExchangeAsync(new byte[] { 2 }, cancellation.Token);
            var last = session.ExchangeAsync(new byte[] { 3 }, deadline.Token);
            var frame = new byte[5];
            await stream.ReadExactlyAsync(frame, deadline.Token);
            await Task.Delay(options.RequestTimeout + TimeSpan.FromMilliseconds(200), deadline.Token);
            await stream.WriteAsync(new byte[] { 0, 0, 0, 1, 11 }, deadline.Token);
            (await slow).Dispose();
            await stream.ReadExactlyAsync(frame, deadline.Token);

            cancellation.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);
            Assert.False(session.IsClosed);
            await stream.WriteAsync(new byte[] { 0, 0, 0, 1, 12 }, deadline.Token);

            await stream.ReadExactlyAsync(frame, deadline.Token);
            Assert.Equal(new byte[] { 0, 0, 0, 1, 3 }, frame);
            await stream.WriteAsync(new byte[] { 0, 0, 0, 1, 13 }, deadline.Token);
            using (var response = await last)
            {
                Assert.Equal(new byte[] { 13 }, response.Memory.ToArray());
            }

            cache.StopAll();
            await context.Tasks.DrainAsync().WaitAsync(deadline.Token);
        }

        /// <summary>Starts a loopback listener whose backlog completes connections without accepting them.</summary>
        /// <returns>The caller-disposed listener.</returns>
        private static TcpListener StartListener()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            return listener;
        }

        /// <summary>Creates the shared state of a transport with a given session limit.</summary>
        /// <param name="capacity">The maximum number of retained sessions.</param>
        /// <param name="shutdownToken">The transport shutdown token.</param>
        /// <returns>The transport state.</returns>
        private static SocketTransportContext CreateContext(int capacity, CancellationToken shutdownToken)
        {
            var options = new DHTNodeOptions { MaxConcurrentRequests = capacity };
            return new SocketTransportContext(options, NullLogger.Instance, shutdownToken);
        }

        /// <summary>Creates a cache whose dispatcher releases unexpected requests.</summary>
        /// <param name="context">The transport state.</param>
        /// <returns>The empty cache.</returns>
        private static TcpSessionCache CreateCache(SocketTransportContext context)
        {
            return new TcpSessionCache(context, (session, request) => request.Dispose(), null);
        }

        /// <summary>Opens a session to a listener and waits until it is established.</summary>
        /// <param name="cache">The cache under test.</param>
        /// <param name="listener">The remote listener.</param>
        /// <param name="cancellationToken">The test deadline.</param>
        /// <returns>The connected session.</returns>
        private static async Task<TcpSession> ConnectAsync(TcpSessionCache cache, TcpListener listener, CancellationToken cancellationToken)
        {
            var session = cache.GetOrConnect((IPEndPoint)listener.LocalEndpoint, null, TimeSpan.FromSeconds(5));
            while (!session.IsConnected)
            {
                await Task.Delay(5, cancellationToken);
            }
            return session;
        }

        /// <summary>Connects a client and hands the accepted socket to the cache under a chosen remote endpoint.</summary>
        /// <param name="cache">The cache under test.</param>
        /// <param name="listener">The local listener.</param>
        /// <param name="endpoint">The remote endpoint the session is indexed by.</param>
        /// <param name="cancellationToken">The test deadline.</param>
        /// <returns>The caller-disposed client side of the connection.</returns>
        private static async Task<TcpClient> AcceptAsync(TcpSessionCache cache, TcpListener listener, IPEndPoint endpoint,
            CancellationToken cancellationToken)
        {
            var client = new TcpClient();
            await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint, cancellationToken);
            Assert.True(cache.TryAccept(await listener.AcceptTcpClientAsync(cancellationToken), endpoint));
            return client;
        }
    }
}
