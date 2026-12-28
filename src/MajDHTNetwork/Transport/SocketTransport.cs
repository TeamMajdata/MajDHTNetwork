using Microsoft.Extensions.Logging;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Transport
{
    /// <summary>Exchanges bounded envelopes through shared UDP sockets and reusable TCP sessions.</summary>
    public sealed class SocketTransport : IAsyncDisposable
    {
        /// <summary>The interval between simultaneous-open attempts.</summary>
        private static readonly TimeSpan s_punchInterval = TimeSpan.FromMilliseconds(200);
        /// <summary>The immutable node options.</summary>
        private readonly DHTNodeOptions _options;
        /// <summary>The dispatcher receiving the transport and observed source.</summary>
        private readonly DHTEnvelopeHandler _handler;
        /// <summary>The isolated diagnostic sink.</summary>
        private readonly ILogger _logger;
        /// <summary>The transport shutdown signal.</summary>
        private readonly CancellationTokenSource _shutdown = new CancellationTokenSource();
        /// <summary>The stable shutdown token, available after resource disposal.</summary>
        private readonly CancellationToken _shutdownToken;
        /// <summary>The live handlers, exchanges and session loops.</summary>
        private readonly TaskTracker _tasks;
        /// <summary>The stateless UDP source-address validation service.</summary>
        private readonly UdpCookies _cookies = new UdpCookies();
        /// <summary>The incoming concurrency limiter.</summary>
        private readonly SemaphoreSlim _slots;
        /// <summary>The outgoing exchange and pending-state limiter.</summary>
        private readonly SemaphoreSlim _outgoingSlots;
        /// <summary>The bounded pending UDP exchanges indexed by pinned endpoint and request digest.</summary>
        private readonly ConcurrentDictionary<UdpExchangeKey, UdpPendingExchange> _udpPending = new ConcurrentDictionary<UdpExchangeKey, UdpPendingExchange>();
        /// <summary>Serializes listener startup and shutdown against new exchanges.</summary>
        private readonly object _lifecycleSync = new object();
        /// <summary>The bounded reusable TCP sessions.</summary>
        private readonly TcpSessionCache _sessions;
        /// <summary>The TCP acceptors, at most one per address family.</summary>
        private readonly List<TcpListener> _tcpListeners = new List<TcpListener>();
        /// <summary>The immutable bound TCP endpoints indexed by address family.</summary>
        private readonly ConcurrentDictionary<AddressFamily, IPEndPoint> _tcpEndpoints = new ConcurrentDictionary<AddressFamily, IPEndPoint>();
        /// <summary>The UDP sockets indexed by address family, including outbound-only fallbacks.</summary>
        private readonly ConcurrentDictionary<AddressFamily, UdpChannel> _udpChannels = new ConcurrentDictionary<AddressFamily, UdpChannel>();
        /// <summary>The accept loop tasks.</summary>
        private readonly List<Task> _tcpLoops = new List<Task>();
        /// <summary>The address family of the first configured listener.</summary>
        private readonly AddressFamily _primaryFamily;
        /// <summary>Whether listener binding completed.</summary>
        private bool _bound;
        /// <summary>Whether new inbound UDP requests may be dispatched.</summary>
        private bool _acceptUdpRequests;
        /// <summary>Whether the UDP receive loops may start.</summary>
        private bool _udpRunning;
        /// <summary>Whether the TCP accept loops have started.</summary>
        private bool _tcpRunning;
        /// <summary>The idempotent stop marker.</summary>
        private int _stopped;
        /// <summary>Gets the assigned TCP listener port of the first configured address family, or zero.</summary>
        public int TcpPort => TcpPortFor(_primaryFamily);
        /// <summary>Gets the assigned UDP listener port of the first configured address family, excluding outbound-only sockets.</summary>
        public int UdpPort => UdpPortFor(_primaryFamily);

        /// <summary>
        /// Creates an unbound transport that delivers every received envelope, together with the transport and observed source,
        /// to a handler. The transport implements the TCP framing, the UDP cookie exchange, retries, replay-safe response
        /// correlation and listener lifetimes, so a node implementation only has to open, dispatch and seal envelopes.
        /// </summary>
        /// <param name="options">The listener addresses, ports, limits and timeouts; they are validated and copied.</param>
        /// <param name="handler">The envelope handler, including transport and observed source.</param>
        /// <param name="logger">An optional standard logger override.</param>
        /// <param name="responseClassifier">An optional response-bit classifier; authentication remains the handler's responsibility.</param>
        /// <exception cref="ArgumentNullException">The handler is null.</exception>
        /// <exception cref="ArgumentException">The options are invalid.</exception>
        public SocketTransport(DHTNodeOptions options, DHTEnvelopeHandler handler, ILogger? logger = null,
            Func<ReadOnlyMemory<byte>, bool>? responseClassifier = null)
        {
            _shutdownToken = _shutdown.Token;
            _options = (options ?? throw new ArgumentNullException(nameof(options))).Snapshot();
            handler = handler ?? throw new ArgumentNullException(nameof(handler));
            _handler = handler;
            _logger = logger ?? options.Logger;
            var context = new SocketTransportContext(_options, _logger, _shutdownToken);
            _tasks = context.Tasks;
            _sessions = new TcpSessionCache(context, DispatchTcp, responseClassifier);
            _slots = new SemaphoreSlim(options.MaxConcurrentRequests, options.MaxConcurrentRequests);
            _outgoingSlots = new SemaphoreSlim(options.MaxConcurrentRequests, options.MaxConcurrentRequests);
            _primaryFamily = options.ListenAddresses[0].AddressFamily;
        }

        /// <summary>Creates a transport for legacy handlers that do not consume endpoint metadata.</summary>
        /// <param name="options">The validated options.</param>
        /// <param name="handler">The legacy envelope handler.</param>
        /// <param name="logger">An optional standard logger override.</param>
        internal SocketTransport(DHTNodeOptions options,
            Func<ReadOnlyMemory<byte>, CancellationToken, Task<ReadOnlyMemory<byte>>> handler, ILogger? logger = null)
            : this(options, (packet, transport, endpoint, token) => handler(packet, token), logger)
        {
        }

        /// <summary>Gets the assigned TCP listener port for an address family.</summary>
        /// <param name="family">The address family.</param>
        /// <returns>The bound port, or zero when no TCP listener exists for the family.</returns>
        public int TcpPortFor(AddressFamily family)
        {
            return _tcpEndpoints.TryGetValue(family, out var endpoint) ? endpoint.Port : 0;
        }

        /// <summary>Gets the assigned UDP listener port for an address family, excluding outbound-only sockets.</summary>
        /// <param name="family">The address family.</param>
        /// <returns>The bound port, or zero when no UDP listener exists for the family.</returns>
        public int UdpPortFor(AddressFamily family)
        {
            return _bound && _udpChannels.TryGetValue(family, out var channel) && channel.Listening ? channel.Endpoint.Port : 0;
        }

        /// <summary>Gets the assigned listener port for a transport and address family.</summary>
        /// <param name="transport">The transport.</param>
        /// <param name="family">The address family.</param>
        /// <returns>The bound port, or zero when no listener exists.</returns>
        public int PortFor(DHTTransport transport, AddressFamily family)
        {
            return transport == DHTTransport.Tcp ? TcpPortFor(family) : UdpPortFor(family);
        }

        /// <summary>Binds requested listeners for every configured address family with reusable TCP source ports.</summary>
        /// <exception cref="InvalidOperationException">The listeners have already been bound.</exception>
        /// <exception cref="SocketException">A requested listener cannot bind.</exception>
        /// <exception cref="OperationCanceledException">The transport has stopped.</exception>
        public void Bind()
        {
            lock (_lifecycleSync)
            {
                _shutdownToken.ThrowIfCancellationRequested();
                if (_bound)
                {
                    throw new InvalidOperationException("The transport is already bound.");
                }
                foreach (var address in _options.ListenAddresses)
                {
                    if (_options.TcpPort.HasValue)
                    {
                        var listener = new TcpListener(address, _options.TcpPort.Value);
                        _tcpListeners.Add(listener);
                        SocketSetup.DisableDualMode(listener.Server);
                        SocketSetup.ConfigureReusableTcp(listener.Server);
                        listener.Start(_options.MaxConcurrentRequests);
                        _tcpEndpoints[address.AddressFamily] = CopyEndpoint((IPEndPoint)listener.LocalEndpoint);
                    }
                    if (_options.UdpPort.HasValue)
                    {
                        if (_udpChannels.ContainsKey(address.AddressFamily))
                        {
                            throw new InvalidOperationException("Bind must precede outbound UDP exchanges when a UDP listener is configured.");
                        }
                        _udpChannels[address.AddressFamily] = CreateUdpChannel(new IPEndPoint(address, _options.UdpPort.Value), true);
                    }
                }
                _bound = true;
            }
        }

        /// <summary>Starts listeners after the local signed contact is available.</summary>
        /// <exception cref="OperationCanceledException">The transport has stopped.</exception>
        public void Run()
        {
            lock (_lifecycleSync)
            {
                _shutdownToken.ThrowIfCancellationRequested();
                if (!_tcpRunning)
                {
                    _tcpRunning = true;
                    foreach (var listener in _tcpListeners)
                    {
                        _tcpLoops.Add(AcceptAsync(listener));
                    }
                }
                _acceptUdpRequests = _bound && _options.UdpPort.HasValue;
                _udpRunning = true;
                foreach (var channel in _udpChannels.Values)
                {
                    StartUdpLoop(channel);
                }
            }
        }

        /// <summary>Creates and binds one UDP socket without accepting IPv4-mapped traffic on IPv6 sockets.</summary>
        /// <param name="endpoint">The local endpoint.</param>
        /// <param name="listening">Whether the socket is a configured listener.</param>
        /// <returns>The bound socket state.</returns>
        /// <exception cref="SocketException">The socket cannot be configured or cannot bind.</exception>
        private static UdpChannel CreateUdpChannel(IPEndPoint endpoint, bool listening)
        {
            var client = new UdpClient(endpoint.AddressFamily);
            try
            {
                SocketSetup.DisableDualMode(client.Client);
                SocketSetup.EnsureDatagramSendBuffer(client.Client);
                client.Client.Bind(endpoint);
                return new UdpChannel(client, CopyEndpoint((IPEndPoint)client.Client.LocalEndPoint!), listening);
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }

        /// <summary>Starts a socket's receiver once loops are allowed and it is not already running.</summary>
        /// <param name="channel">The UDP socket state.</param>
        private void StartUdpLoop(UdpChannel channel)
        {
            if (_udpRunning && !channel.Running)
            {
                channel.Running = true;
                channel.Loop = ReceiveAsync(channel);
            }
        }

        /// <summary>Ensures ordinary outbound UDP works for an address family even when no UDP listener exists for it.</summary>
        /// <param name="family">The destination address family.</param>
        /// <returns>The listener or outbound-only socket for the family.</returns>
        /// <exception cref="SocketException">The outbound-only socket cannot bind.</exception>
        /// <exception cref="OperationCanceledException">The transport has stopped.</exception>
        private UdpChannel EnsureUdpSocket(AddressFamily family)
        {
            lock (_lifecycleSync)
            {
                _shutdownToken.ThrowIfCancellationRequested();
                if (!_udpChannels.TryGetValue(family, out var channel))
                {
                    var address = _options.ListenAddress(family)
                        ?? (family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any);
                    channel = CreateUdpChannel(new IPEndPoint(address, 0), false);
                    _udpChannels[family] = channel;
                    DHTLog.Write(_logger, LogLevel.Debug, "Created a shared outbound-only UDP socket; inbound UDP punching is unavailable.");
                }
                _udpRunning = true;
                StartUdpLoop(channel);
                return channel;
            }
        }

        /// <summary>Accepts persistent TCP sessions within the bounded cache.</summary>
        /// <param name="listener">The bound listener.</param>
        /// <returns>Completion when the listener closes.</returns>
        private async Task AcceptAsync(TcpListener listener)
        {
            try
            {
                while (!_shutdown.IsCancellationRequested)
                {
                    var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    if (!(client.Client.RemoteEndPoint is IPEndPoint endpoint))
                    {
                        client.Dispose();
                        continue;
                    }
                    if (!_sessions.TryAccept(client, CopyEndpoint(endpoint)))
                    {
                        client.Dispose();
                    }
                }
            }
            catch (Exception exception) when (_shutdown.IsCancellationRequested || exception is SocketException || exception is ObjectDisposedException)
            {
                if (!_shutdown.IsCancellationRequested)
                {
                    DHTLog.Write(_logger, LogLevel.Error, "TCP accept loop stopped: ", exception);
                }
            }
        }

        /// <summary>
        /// Demultiplexes replies before applying incoming request concurrency limits. Datagrams land in the channel's reusable
        /// receive buffer, and only the frames that have a consumer are copied into pooled buffers that the consumer releases.
        /// </summary>
        /// <param name="channel">The receiving UDP socket.</param>
        /// <returns>Completion when the socket closes.</returns>
        private async Task ReceiveAsync(UdpChannel channel)
        {
            try
            {
                while (!_shutdown.IsCancellationRequested)
                {
                    SocketReceiveFromResult received;
                    try
                    {
                        received = await channel.Client.Client.ReceiveFromAsync(channel.ReceiveSegment, SocketFlags.None, channel.AnySource)
                            .ConfigureAwait(false);
                    }
                    catch (SocketException) when (!_shutdown.IsCancellationRequested)
                    {
                        DHTLog.Write(_logger, LogLevel.Warning, "Transient UDP receive failure.");
                        await Task.Delay(10, _shutdownToken).ConfigureAwait(false);
                        continue;
                    }
                    if (received.ReceivedBytes > UdpCookies.MaxDatagram || !(received.RemoteEndPoint is IPEndPoint source))
                    {
                        continue;
                    }
                    var datagram = channel.ReceiveBuffer.AsMemory(0, received.ReceivedBytes);
                    if (RouteUdpReply(datagram, source))
                    {
                        continue;
                    }
                    if (!_acceptUdpRequests || !channel.Listening || !IsUdpRequestFrame(datagram.Span) || !_slots.Wait(0))
                    {
                        continue;
                    }
                    _tasks.Track(ServeUdpAsync(PooledBuffer.Copy(datagram.Span), source));
                }
            }
            catch (Exception exception) when (_shutdown.IsCancellationRequested || exception is SocketException || exception is ObjectDisposedException)
            {
                if (!_shutdown.IsCancellationRequested)
                {
                    DHTLog.Write(_logger, LogLevel.Error, "UDP receive loop stopped: ", exception);
                }
            }
        }

        /// <summary>Checks whether a datagram could be an inbound hello or cookie-bearing request.</summary>
        /// <param name="packet">The received datagram.</param>
        /// <returns>Whether incoming dispatch is applicable.</returns>
        private static bool IsUdpRequestFrame(ReadOnlySpan<byte> packet)
        {
            return UdpCookies.IsFrame(packet, 0) || UdpCookies.IsFrame(packet, 2);
        }

        /// <summary>Routes challenges and correlated replies only to their pinned pending exchange.</summary>
        /// <param name="datagram">The received datagram in the reusable receive buffer, valid until the next receive.</param>
        /// <param name="source">The observed source endpoint.</param>
        /// <returns>Whether this is a reply or challenge, including unmatched frames to discard.</returns>
        private bool RouteUdpReply(ReadOnlyMemory<byte> datagram, IPEndPoint source)
        {
            var challengeDigest = UdpCookies.ChallengeDigest(datagram);
            if (challengeDigest.HasValue)
            {
                if (_udpPending.TryGetValue(new UdpExchangeKey(source, challengeDigest.Value.Span), out var pending))
                {
                    Deliver(pending.Challenge, datagram.Span);
                }
                return true;
            }
            var replyDigest = UdpCookies.ReplyDigest(datagram);
            if (replyDigest.HasValue)
            {
                if (_udpPending.TryGetValue(new UdpExchangeKey(source, replyDigest.Value.Span), out var pending)
                    && pending.RequestSent)
                {
                    var response = UdpCookies.OpenReply(datagram, pending.Digest);
                    if (response.HasValue)
                    {
                        Deliver(pending.Response, response.Value.Span);
                    }
                }
                return true;
            }
            if (UdpCookies.IsFrame(datagram.Span, 3))
            {
                UdpPendingExchange? only = null;
                foreach (var pending in _udpPending.Values)
                {
                    if (!pending.Endpoint.Equals(source))
                    {
                        continue;
                    }
                    if (only != null)
                    {
                        return true;
                    }
                    only = pending;
                }
                var response = UdpCookies.OpenReply(datagram);
                if (only != null && only.RequestSent && response.HasValue)
                {
                    Deliver(only.Response, response.Value.Span);
                }
                return true;
            }
            return UdpCookies.IsFrame(datagram.Span, 1) || UdpCookies.IsFrame(datagram.Span, 4);
        }

        /// <summary>Copies a routed frame into its own pooled buffer and completes a pending signal with it.</summary>
        /// <param name="signal">The challenge or response signal of the pending exchange.</param>
        /// <param name="frame">The sealed packet or challenge bytes in the reusable receive buffer.</param>
        /// <remarks>A signal that was already completed, or closed by a finished exchange, refuses the frame and it is released here.</remarks>
        private static void Deliver(TaskCompletionSource<PooledBuffer> signal, ReadOnlySpan<byte> frame)
        {
            if (signal.Task.IsCompleted)
            {
                return;
            }
            var copy = PooledBuffer.Copy(frame);
            if (!signal.TrySetResult(copy))
            {
                copy.Dispose();
            }
        }

        /// <summary>Schedules a TCP request without blocking the session reader or its response slot.</summary>
        /// <param name="session">The pinned connected session.</param>
        /// <param name="request">The received encrypted envelope, released by the dispatcher once its handler can no longer read it.</param>
        private void DispatchTcp(TcpSession session, PooledBuffer request)
        {
            if (_shutdown.IsCancellationRequested || !_slots.Wait(0))
            {
                request.Dispose();
                session.CompleteIncoming();
                session.Stop();
                return;
            }
            _tasks.Track(ServeTcpAsync(session, request));
        }

        /// <summary>Serves one frame while the session independently receives other traffic.</summary>
        /// <param name="session">The connection receiving the request.</param>
        /// <param name="request">The received encrypted envelope, released once the handler has finished with it and the reply was sent.</param>
        /// <returns>Completion after response transmission, rejection or cancellation.</returns>
        /// <remarks>
        /// A rejected request produces no reply and leaves the connection open, exactly like a dropped datagram. The duplex
        /// session may be carrying this side's own outstanding exchange with the same peer, so closing it here would abort
        /// that exchange as well. Only a failed response transmission closes the connection, because the frame may have been
        /// partially written.
        /// </remarks>
        private async Task ServeTcpAsync(TcpSession session, PooledBuffer request)
        {
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(_shutdownToken, session.Token);
            cancellation.CancelAfter(_options.RequestTimeout + _options.RequestTimeout);
            Task<ReadOnlyMemory<byte>>? handling = null;
            try
            {
                ReadOnlyMemory<byte> response;
                try
                {
                    handling = StartHandler(request.Memory, DHTTransport.Tcp, session.Endpoint, cancellation.Token);
                    response = await TaskObserver.AwaitCancellableAsync(handling, cancellation.Token).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    DHTLog.Write(_logger, LogLevel.Debug, "Rejected TCP request: ", exception);
                    return;
                }
                try
                {
                    await session.SendAsync(response, cancellation.Token).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    DHTLog.Write(_logger, LogLevel.Debug, "TCP response transmission failed: ", exception);
                    session.Stop();
                }
            }
            finally
            {
                ReleaseAfter(handling, request);
                session.CompleteIncoming();
                _slots.Release();
            }
        }

        /// <summary>Validates a UDP cookie before dispatch and returns a digest-correlated reply.</summary>
        /// <param name="datagram">The received transport frame, released once the handler has finished with it and the reply was sent.</param>
        /// <param name="source">The observed source endpoint.</param>
        /// <returns>Completion after cleanup.</returns>
        private async Task ServeUdpAsync(PooledBuffer datagram, IPEndPoint source)
        {
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(_shutdownToken);
            cancellation.CancelAfter(_options.RequestTimeout + _options.RequestTimeout);
            Task<ReadOnlyMemory<byte>>? handling = null;
            try
            {
                var challenge = _cookies.Challenge(datagram.Memory.Span, source);
                if (challenge != null)
                {
                    await SendUdpAsync(challenge, source, cancellation.Token).ConfigureAwait(false);
                    return;
                }
                var request = _cookies.OpenRequest(datagram.Memory, source);
                if (!request.HasValue)
                {
                    return;
                }
                var digest = Crypto.Hash(request.Value.Span);
                handling = StartHandler(request.Value, DHTTransport.Udp, source, cancellation.Token);
                var reply = await TaskObserver.AwaitCancellableAsync(handling, cancellation.Token).ConfigureAwait(false);
                using var owner = new PooledBuffer(reply.Length + UdpCookies.CorrelatedPrefixLength);
                UdpCookies.WriteReply(reply.Span, digest, owner.Memory.Span);
                await SendUdpAsync(owner.Memory, source, cancellation.Token).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                DHTLog.Write(_logger, LogLevel.Debug, "Rejected UDP request: ", exception);
            }
            finally
            {
                ReleaseAfter(handling, datagram);
                _slots.Release();
            }
        }

        /// <summary>Starts user dispatch independently so synchronous handlers cannot block readers or shutdown.</summary>
        /// <param name="packet">The received encrypted request, which stays valid until the returned task completes.</param>
        /// <param name="transport">The receiving protocol.</param>
        /// <param name="endpoint">The observed endpoint to copy before exposing it to the handler.</param>
        /// <param name="cancellationToken">The bounded incoming request lifetime.</param>
        /// <returns>The handler's task, which the caller awaits with a cancellable wait.</returns>
        private Task<ReadOnlyMemory<byte>> StartHandler(ReadOnlyMemory<byte> packet, DHTTransport transport,
            IPEndPoint endpoint, CancellationToken cancellationToken)
        {
            var source = CopyEndpoint(endpoint);
            return Task.Run(() => _handler(packet, transport, source, cancellationToken), cancellationToken);
        }

        /// <summary>Releases a request frame once its handler can no longer read it.</summary>
        /// <param name="handling">The handler's task, or null when no handler was started.</param>
        /// <param name="frame">The received frame the handler borrows.</param>
        /// <remarks>
        /// A cancelled wait abandons a handler that may still be running, so the frame is then released by a continuation when
        /// the handler finishes rather than while it may still be reading the frame.
        /// </remarks>
        private static void ReleaseAfter(Task? handling, PooledBuffer frame)
        {
            if (handling == null || handling.IsCompleted)
            {
                frame.Dispose();
                return;
            }
            _ = handling.ContinueWith(static (completed, state) => ((PooledBuffer)state!).Dispose(), frame, CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }

        /// <summary>Sends a UDP frame through the bound socket of the destination's address family.</summary>
        /// <param name="packet">The complete transport frame.</param>
        /// <param name="destination">The pinned or observed endpoint.</param>
        /// <param name="cancellationToken">The exchange lifetime.</param>
        /// <returns>Completion after the datagram send.</returns>
        /// <exception cref="IOException">No socket exists for the destination address family.</exception>
        private async Task SendUdpAsync(ReadOnlyMemory<byte> packet, IPEndPoint destination, CancellationToken cancellationToken)
        {
            if (!_udpChannels.TryGetValue(destination.AddressFamily, out var channel))
            {
                throw new IOException("No UDP socket exists for the destination address family.");
            }
            await channel.Send.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                await channel.Client.Client.SendToAsync(Crypto.Array(packet), SocketFlags.None, destination).ConfigureAwait(false);
            }
            finally
            {
                channel.Send.Release();
            }
        }

        /// <summary>Exchanges directly through one protocol at an explicitly selected endpoint.</summary>
        /// <param name="transport">The single protocol to use.</param>
        /// <param name="endpoint">The exact pinned remote endpoint.</param>
        /// <param name="packet">The sealed request.</param>
        /// <param name="cancellationToken">Cancels queueing and exchange.</param>
        /// <param name="counter">An optional counter of transmissions and unanswered transmissions for packet-loss statistics.</param>
        /// <returns>
        /// The response in the pooled frame it arrived in; the caller must authenticate its sender and request identifier and
        /// release the frame by disposing the view once it has copied whatever it keeps.
        /// </returns>
        /// <exception cref="IOException">The packet, endpoint or transport is invalid, or no response arrives.</exception>
        /// <exception cref="OperationCanceledException">The exchange or transport was cancelled.</exception>
        public Task<OwnedMemory> ExchangeAtAsync(DHTTransport transport, IPEndPoint endpoint,
            ReadOnlyMemory<byte> packet, CancellationToken cancellationToken, TransmissionCounter? counter = null)
        {
            return StartExchange(transport, endpoint, packet, cancellationToken, false, counter);
        }

        /// <summary>Retries direct punching within one request budget and retains a successful TCP session.</summary>
        /// <param name="transport">The protocol whose local listener port must be reused.</param>
        /// <param name="endpoint">The pinned remote endpoint observed by the rendezvous peer.</param>
        /// <param name="packet">The identical signed encrypted punch request on every retry.</param>
        /// <param name="cancellationToken">Cancels the complete punching attempt.</param>
        /// <returns>The encrypted response in its pooled frame, requiring caller authentication, token correlation and release.</returns>
        /// <exception cref="IOException">A matching listener is unavailable or punching fails.</exception>
        /// <exception cref="OperationCanceledException">The exchange or transport was cancelled.</exception>
        public Task<OwnedMemory> PunchAsync(DHTTransport transport, IPEndPoint endpoint,
            ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
        {
            return StartExchange(transport, endpoint, packet, cancellationToken, true, null);
        }

        /// <summary>Registers outgoing work before shutdown can start draining it.</summary>
        /// <param name="transport">The selected protocol.</param>
        /// <param name="endpoint">The explicitly pinned endpoint.</param>
        /// <param name="packet">The immutable request for the lifetime of the task.</param>
        /// <param name="cancellationToken">The caller's cancellation.</param>
        /// <param name="punch">Whether a listener and a single short retry budget are required.</param>
        /// <param name="counter">An optional transmission counter; punching is never counted.</param>
        /// <returns>The tracked exchange task.</returns>
        /// <exception cref="OperationCanceledException">The transport has stopped.</exception>
        private Task<OwnedMemory> StartExchange(DHTTransport transport, IPEndPoint endpoint,
            ReadOnlyMemory<byte> packet, CancellationToken cancellationToken, bool punch, TransmissionCounter? counter)
        {
            lock (_lifecycleSync)
            {
                _shutdownToken.ThrowIfCancellationRequested();
                var task = ExchangeCoreAsync(transport, CopyEndpoint(endpoint), packet, cancellationToken, punch, counter);
                _tasks.Track(task, false);
                return task;
            }
        }

        /// <summary>Bounds outgoing state and applies the requested exchange or punching budget.</summary>
        /// <param name="transport">The selected protocol.</param>
        /// <param name="endpoint">The pinned endpoint snapshot.</param>
        /// <param name="packet">The immutable encrypted request.</param>
        /// <param name="cancellationToken">The caller's cancellation.</param>
        /// <param name="punch">Whether to require a reusable local listener.</param>
        /// <param name="counter">An optional transmission counter.</param>
        /// <returns>The opaque response in its pooled frame, which the caller releases.</returns>
        /// <exception cref="IOException">Validation, connection or response retrieval fails.</exception>
        /// <exception cref="OperationCanceledException">The caller, budget or transport was cancelled.</exception>
        private async Task<OwnedMemory> ExchangeCoreAsync(DHTTransport transport,
            IPEndPoint endpoint, ReadOnlyMemory<byte> packet, CancellationToken cancellationToken, bool punch, TransmissionCounter? counter)
        {
            var hasInvalidLength = packet.Length == 0 || packet.Length > Wire.MaxPacket;
            var hasInvalidTransport = transport != DHTTransport.Tcp && transport != DHTTransport.Udp;
            if (hasInvalidLength || endpoint.Port == 0 || hasInvalidTransport)
            {
                throw new IOException("Invalid destination or invalid encrypted packet size.");
            }
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _shutdownToken);
            if (punch || transport == DHTTransport.Tcp)
            {
                lifetime.CancelAfter(_options.RequestTimeout);
            }
            lifetime.Token.ThrowIfCancellationRequested();
            if (!_outgoingSlots.Wait(0))
            {
                throw new OutgoingLimitException();
            }
            try
            {
                if (transport == DHTTransport.Udp)
                {
                    if (punch && (!_acceptUdpRequests || UdpPortFor(endpoint.AddressFamily) == 0))
                    {
                        throw new IOException("UDP punching requires an active UDP listener of the destination address family.");
                    }
                    EnsureUdpSocket(endpoint.AddressFamily);
                    return new OwnedMemory(await ExchangeUdpAsync(endpoint, packet, lifetime.Token, punch, counter).ConfigureAwait(false));
                }
                if (punch && (!_tcpRunning || TcpPortFor(endpoint.AddressFamily) == 0))
                {
                    throw new IOException("TCP punching requires an active TCP listener of the destination address family.");
                }
                Exception? last = null;
                do
                {
                    try
                    {
                        _tcpEndpoints.TryGetValue(endpoint.AddressFamily, out var local);
                        var session = _sessions.GetOrConnect(endpoint, local, punch ? s_punchInterval : _options.RequestTimeout);
                        var response = await session.ExchangeAsync(packet, lifetime.Token).ConfigureAwait(false);
                        counter?.Delivered();
                        return new OwnedMemory(response);
                    }
                    catch (Exception exception) when (IsTransportFailure(exception))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        _shutdownToken.ThrowIfCancellationRequested();
                        counter?.Dropped();
                        lifetime.Token.ThrowIfCancellationRequested();
                        if (!punch)
                        {
                            throw new IOException("TCP exchange failed.", exception);
                        }
                        last = exception;
                    }
                    await Task.Delay(25, lifetime.Token).ConfigureAwait(false);
                }
                while (!lifetime.IsCancellationRequested);
                throw new IOException("TCP punching budget exhausted.", last);
            }
            catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested && !_shutdown.IsCancellationRequested)
            {
                throw new IOException("The transport request budget expired.", exception);
            }
            finally
            {
                _outgoingSlots.Release();
            }
        }

        /// <summary>Retries UDP through one socket, preserving the request and source port after packet loss.</summary>
        /// <param name="endpoint">The pinned destination.</param>
        /// <param name="packet">The identical sealed request for every retransmission.</param>
        /// <param name="cancellationToken">The overall exchange lifetime.</param>
        /// <param name="punch">Whether retries use short intervals within one parent budget.</param>
        /// <param name="counter">An optional counter receiving one entry per completed attempt.</param>
        /// <returns>The correlated sealed response from the pinned endpoint, in a pooled frame the caller releases.</returns>
        /// <exception cref="IOException">The pending entry conflicts or all retries expire.</exception>
        /// <exception cref="OperationCanceledException">The overall lifetime is cancelled.</exception>
        private async Task<PooledBuffer> ExchangeUdpAsync(IPEndPoint endpoint, ReadOnlyMemory<byte> packet,
            CancellationToken cancellationToken, bool punch, TransmissionCounter? counter)
        {
            var digest = Crypto.Hash(packet.Span);
            var key = new UdpExchangeKey(endpoint, digest);
            var pending = new UdpPendingExchange(endpoint, digest);
            if (!_udpPending.TryAdd(key, pending))
            {
                throw new IOException("An identical UDP request is already pending for this endpoint.");
            }
            try
            {
                var hello = UdpCookies.Hello(digest);
                using var request = new PooledBuffer(packet.Length + UdpCookies.CorrelatedPrefixLength);
                var hasRequest = false;
                // All attempts share one request timeout, like a TCP exchange, so that a silent endpoint costs the same on both transports.
                var attemptTimeout = punch ? s_punchInterval : TimeSpan.FromTicks(_options.RequestTimeout.Ticks / _options.UdpAttempts);
                for (var attempt = 0; punch || attempt < _options.UdpAttempts; attempt++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    timeout.CancelAfter(attemptTimeout);
                    try
                    {
                        if (!hasRequest)
                        {
                            await SendUdpAsync(hello, endpoint, timeout.Token).ConfigureAwait(false);
                            // The challenge frame stays with the pending exchange, which releases it when the exchange ends.
                            var challenge = await TaskObserver.AwaitCancellableAsync(pending.Challenge.Task, timeout.Token).ConfigureAwait(false);
                            if (!UdpCookies.WriteRequest(challenge.Memory.Span, packet.Span, digest, request.Memory.Span))
                            {
                                throw new InvalidDataException("Invalid UDP return-reachability challenge.");
                            }
                            hasRequest = true;
                        }
                        pending.MarkRequestSent();
                        await SendUdpAsync(request.Memory, endpoint, timeout.Token).ConfigureAwait(false);
                        var response = await TaskObserver.AwaitCancellableAsync(pending.Response.Task, timeout.Token).ConfigureAwait(false);
                        counter?.Delivered();
                        pending.MarkResponseDelivered();
                        return response;
                    }
                    catch (Exception exception) when (IsTransportFailure(exception))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        // A lost hello, challenge, request or response all leave this attempt unanswered.
                        counter?.Dropped();
                    }
                }
                throw new IOException("UDP retry budget exhausted.");
            }
            finally
            {
                _udpPending.TryRemove(key, out var ignored);
                pending.Release();
            }
        }

        /// <summary>Identifies failures that permit a transport fallback or punch retry.</summary>
        /// <param name="exception">The observed failure.</param>
        /// <returns>Whether the failure is a transport or lifetime failure.</returns>
        private static bool IsTransportFailure(Exception exception)
        {
            return exception is SocketException || exception is IOException
                || exception is OperationCanceledException || exception is ObjectDisposedException;
        }

        /// <summary>Copies an endpoint so callers and handlers cannot mutate cache keys.</summary>
        /// <param name="endpoint">The endpoint to snapshot.</param>
        /// <returns>An independent endpoint.</returns>
        private static IPEndPoint CopyEndpoint(IPEndPoint endpoint)
        {
            return NetworkScope.CopyEndpoint(endpoint);
        }

        /// <summary>Cancels all pending operations and closes every listener and TCP session.</summary>
        public void Stop()
        {
            lock (_lifecycleSync)
            {
                if (Interlocked.Exchange(ref _stopped, 1) != 0)
                {
                    return;
                }
                _shutdown.Cancel();
                foreach (var listener in _tcpListeners)
                {
                    listener.Stop();
                }
                foreach (var channel in _udpChannels.Values)
                {
                    channel.Client.Dispose();
                }
                _sessions.StopAll();
            }
        }

        /// <summary>Stops listeners and drains all tracked exchanges, handlers and session readers.</summary>
        /// <returns>Completion after transport-owned work is drained.</returns>
        public async ValueTask DisposeAsync()
        {
            Stop();
            var loops = new List<Task>(_tcpLoops);
            foreach (var channel in _udpChannels.Values)
            {
                loops.Add(channel.Loop);
            }
            await Task.WhenAll(loops).ConfigureAwait(false);
            await _tasks.DrainAsync().ConfigureAwait(false);
            _slots.Dispose();
            _outgoingSlots.Dispose();
            foreach (var channel in _udpChannels.Values)
            {
                channel.Send.Dispose();
            }
            _cookies.Dispose();
            _shutdown.Dispose();
        }
    }
}
