#nullable enable

using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Transport;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>
    /// Checks that a transport can connect to an endpoint again right after it closed a session with it. Every connection starts
    /// at the listening port, so a socket pair that lingers in the system after an orderly close would prevent this.
    /// </summary>
    public sealed class TcpReconnectionTests
    {
        /// <summary>The request that the listening side leaves unanswered.</summary>
        private const byte Unanswered = 1;
        /// <summary>A request that is answered.</summary>
        private const byte Answered = 2;
        /// <summary>The bit that a response adds to its request.</summary>
        private const byte ResponseBit = 0x80;

        /// <summary>A peer that left one request unanswered can be reached again within moments.</summary>
        /// <param name="isBusy">Whether the peer keeps sending requests over the same connection meanwhile.</param>
        /// <returns>Completion after the second request was answered.</returns>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task SilencePreventsNoLaterConnection(bool isBusy)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            // The end of a busy connection may coincide with a transfer in either direction, so several pairs try it.
            var pairs = new Task[isBusy ? 8 : 1];
            for (var index = 0; index < pairs.Length; index++)
            {
                pairs[index] = ReconnectAfterSilenceAsync(isBusy, deadline.Token);
            }
            await Task.WhenAll(pairs);
        }

        /// <summary>Leaves one request unanswered until the requester closes the connection, and lets it send another one.</summary>
        /// <param name="isBusy">Whether the silent peer keeps sending requests over the same connection meanwhile.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>Completion after the second request was answered.</returns>
        private static async Task ReconnectAfterSilenceAsync(bool isBusy, CancellationToken token)
        {
            var asked = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var closed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var server = Start(TimeSpan.FromSeconds(20), async (request, lifetime) =>
            {
                if (request.Span[0] == Unanswered)
                {
                    using var registration = lifetime.Register(() => closed.TrySetResult(true));
                    asked.SetResult(true);
                    await closed.Task;
                }
                return await Answer(request, lifetime);
            });
            await using var client = Start(TimeSpan.FromMilliseconds(300), Answer);
            var unanswered = Assert.ThrowsAnyAsync<IOException>(() => ExchangeAsync(client, server, Unanswered, token));
            await asked.Task.WaitAsync(token);
            while (isBusy && !closed.Task.IsCompleted)
            {
                try
                {
                    await ExchangeAsync(server, client, Answered, token);
                }
                catch (IOException)
                {
                    Assert.True(closed.Task.IsCompleted, "Only the end of the connection may interrupt the requests of the peer.");
                }
            }
            await unanswered;
            await closed.Task.WaitAsync(token);
            var clock = Stopwatch.StartNew();
            while (true)
            {
                try
                {
                    await ExchangeAsync(client, server, Answered, token);
                    return;
                }
                catch (IOException) when (clock.Elapsed < TimeSpan.FromSeconds(2))
                {
                    // The peer may notice the end a moment before this side has released the socket.
                    await Task.Delay(20, token);
                }
            }
        }

        /// <summary>A peer whose idle session made room for another one can be reached again at once.</summary>
        /// <returns>Completion after both peers answered repeatedly.</returns>
        [Fact]
        public async Task EvictionPreventsNoLaterConnection()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await using var first = Start(TimeSpan.FromSeconds(5), Answer);
            await using var second = Start(TimeSpan.FromSeconds(5), Answer);
            await using var client = Start(TimeSpan.FromSeconds(5), Answer, capacity: 1);
            for (var round = 0; round < 3; round++)
            {
                await ExchangeAsync(client, first, Answered, deadline.Token);
                await ExchangeAsync(client, second, Answered, deadline.Token);
            }
        }

        /// <summary>A transport that restarts at the same port can reach the peers of its previous run at once.</summary>
        /// <returns>Completion after the restarted transport received a response.</returns>
        [Fact]
        public async Task RestartsPreventNoLaterConnection()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await using var peer = Start(TimeSpan.FromSeconds(5), Answer);
            int port;
            await using (var previous = Start(TimeSpan.FromSeconds(5), Answer))
            {
                port = previous.TcpPort;
                await ExchangeAsync(previous, peer, Answered, deadline.Token);
            }
            await using var restarted = Start(TimeSpan.FromSeconds(5), Answer, port);
            await ExchangeAsync(restarted, peer, Answered, deadline.Token);
        }

        /// <summary>
        /// A stopping responder ends the connection in an orderly way while the requester may still be reading the response, and
        /// resets it, which leaves nothing behind in the system, once the request timeout is over.
        /// </summary>
        /// <param name="isOverdue">Whether the responder stops after its request timeout.</param>
        /// <returns>Completion after the requester observed how the connection ended.</returns>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task StoppingLosesNoRecentResponse(bool isOverdue)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;
            var expected = new byte[50000];
            var timeout = isOverdue ? TimeSpan.FromMilliseconds(300) : TimeSpan.FromSeconds(10);
            await using var server = Start(timeout, (request, lifetime) => Task.FromResult<ReadOnlyMemory<byte>>(expected));
            using var client = new TcpClient(AddressFamily.InterNetwork);
            await client.ConnectAsync(IPAddress.Loopback, server.TcpPort, token);
            var stream = client.GetStream();
            await stream.WriteAsync(new byte[] { 0, 0, 0, 1, Answered }, token);
            var prefix = new byte[4];
            await stream.ReadExactlyAsync(prefix, token);
            Assert.Equal(expected.Length, BinaryPrimitives.ReadInt32BigEndian(prefix));
            var received = new byte[expected.Length];
            if (isOverdue)
            {
                await stream.ReadExactlyAsync(received, token);
                await Task.Delay(timeout * 2, token);
                server.Stop();
                await Task.Delay(100, token);
                // After an orderly end, the requester could still send.
                await Assert.ThrowsAnyAsync<IOException>(() => stream.WriteAsync(prefix, token).AsTask());
                return;
            }
            // The response is on its way, but the requester is slow to read it.
            await Task.Delay(100, token);
            server.Stop();
            await Task.Delay(100, token);
            await stream.ReadExactlyAsync(received, token);
            Assert.Equal(0, await stream.ReadAsync(prefix, token));
        }

        /// <summary>Sends a request and waits for its response.</summary>
        /// <param name="source">The requesting transport.</param>
        /// <param name="destination">The answering transport.</param>
        /// <param name="value">The request.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>Completion after the response arrived.</returns>
        private static async Task ExchangeAsync(SocketTransport source, SocketTransport destination, byte value, CancellationToken token)
        {
            var endpoint = new IPEndPoint(IPAddress.Loopback, destination.TcpPort);
            using var response = await source.ExchangeAtAsync(DHTTransport.Tcp, endpoint, new[] { value }, token);
            Assert.Equal(new[] { (byte)(value | ResponseBit) }, response.Bytes.ToArray());
        }

        /// <summary>Answers a request.</summary>
        /// <param name="request">The request.</param>
        /// <param name="lifetime">The handler lifetime.</param>
        /// <returns>The response.</returns>
        private static Task<ReadOnlyMemory<byte>> Answer(ReadOnlyMemory<byte> request, CancellationToken lifetime)
        {
            return Task.FromResult<ReadOnlyMemory<byte>>(new[] { (byte)(request.Span[0] | ResponseBit) });
        }

        /// <summary>Starts a transport with only a TCP listener.</summary>
        /// <param name="requestTimeout">The time a peer has to answer.</param>
        /// <param name="handler">Answers requests.</param>
        /// <param name="port">The port, or zero for a free one.</param>
        /// <param name="capacity">The maximum number of sessions.</param>
        /// <returns>The running transport.</returns>
        private static SocketTransport Start(TimeSpan requestTimeout, Func<ReadOnlyMemory<byte>, CancellationToken, Task<ReadOnlyMemory<byte>>> handler,
            int port = 0, int capacity = 8)
        {
            var options = Options(DHTTransport.Tcp);
            options.TcpPort = port;
            options.RequestTimeout = requestTimeout;
            options.MaxConcurrentRequests = capacity;
            var transport = new SocketTransport(options.Snapshot(), (request, protocol, source, lifetime) => handler(request, lifetime), null,
                frame => (frame.Span[0] & ResponseBit) != 0);
            transport.Bind();
            transport.Run();
            return transport;
        }
    }
}
