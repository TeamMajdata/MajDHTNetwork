using Microsoft.Extensions.Logging;
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Transport
{
    /// <summary>Owns a persistent, endpoint-pinned duplex TCP connection with one outbound response slot.</summary>
    internal sealed class TcpSession
    {
        /// <summary>The owning session cache and request dispatcher.</summary>
        private readonly TcpSessionCache _owner;
        /// <summary>The owned accepted or actively connecting socket.</summary>
        private readonly TcpClient _client;
        /// <summary>
        /// The stream of the connection, set before it is ready. The client refuses to return it once the peer reset the
        /// connection, whereas using it then fails like any other transfer.
        /// </summary>
        private NetworkStream? _stream;
        /// <summary>The linked connection lifetime, also enforcing an idle timeout.</summary>
        private readonly CancellationTokenSource _lifetime;
        /// <summary>The stable token, valid even after the source is disposed.</summary>
        private readonly CancellationToken _token;
        /// <summary>The budget for an active-open attempt.</summary>
        private readonly TimeSpan _connectTimeout;
        /// <summary>The finite idle lifetime after connection succeeds.</summary>
        private readonly TimeSpan _idleTimeout;
        /// <summary>Serializes outbound requests and their response slot.</summary>
        private readonly SemaphoreSlim _exchangeGate = new SemaphoreSlim(1, 1);
        /// <summary>Serializes request and response writes into complete frames.</summary>
        private readonly SemaphoreSlim _sendGate = new SemaphoreSlim(1, 1);
        /// <summary>Protects the outbound response slot.</summary>
        private readonly object _responseSync = new object();
        /// <summary>The reusable length prefix of received frames, owned by the single reader loop.</summary>
        private readonly byte[] _readPrefix = new byte[StreamFraming.FramePrefixLength];
        /// <summary>The reusable length prefix of sent frames, serialized by the send gate.</summary>
        private readonly byte[] _writePrefix = new byte[StreamFraming.FramePrefixLength];
        /// <summary>The connection establishment result.</summary>
        private readonly TaskCompletionSource<bool> _ready =
            new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        /// <summary>The response to the one currently outstanding outbound request, as the pooled frame it arrived in.</summary>
        private TaskCompletionSource<PooledBuffer>? _response;
        /// <summary>The expected untrusted response operation when the request has a known header.</summary>
        private byte? _expectedKind;
        /// <summary>The last read or write timestamp used for idle eviction.</summary>
        private long _lastActivity = Stopwatch.GetTimestamp();
        /// <summary>The number of active or queued outgoing requests.</summary>
        private int _outgoing;
        /// <summary>The number of dispatched incoming handlers.</summary>
        private int _incoming;
        /// <summary>The successful connection marker.</summary>
        private int _connected;
        /// <summary>The idempotent connection close marker.</summary>
        private int _closed;
        /// <summary>The number of frames this side began to send.</summary>
        private long _sentFrames;
        /// <summary>The number of those frames that the peer has read, because it answered the last one of them.</summary>
        private long _confirmedFrames;
        /// <summary>Whether the connection failed, so that nobody relies on what it still carries.</summary>
        private volatile bool _hasFailed;
        /// <summary>Gets the unique transport-owned session identifier.</summary>
        internal long Id { get; }
        /// <summary>Gets the pinned remote endpoint, never supplied directly to a user handler.</summary>
        internal IPEndPoint Endpoint { get; }
        /// <summary>Gets the connection lifetime.</summary>
        internal CancellationToken Token => _token;
        /// <summary>Gets whether the connection is closing or closed.</summary>
        internal bool IsClosed => Volatile.Read(ref _closed) != 0 || _token.IsCancellationRequested;
        /// <summary>Gets whether the active open or accept has completed.</summary>
        internal bool IsConnected => Volatile.Read(ref _connected) != 0;
        /// <summary>Gets whether an established session can be safely evicted.</summary>
        internal bool IsIdle => IsConnected && Volatile.Read(ref _outgoing) == 0 && Volatile.Read(ref _incoming) == 0;
        /// <summary>Gets the monotonic last-activity timestamp.</summary>
        internal long LastActivity => Interlocked.Read(ref _lastActivity);

        /// <summary>Takes ownership of one socket and its pinned endpoint.</summary>
        /// <param name="owner">The cache that retains the session and dispatches its incoming requests.</param>
        /// <param name="id">The unique session identifier.</param>
        /// <param name="client">The owned connected or unconnected socket.</param>
        /// <param name="endpoint">The immutable remote endpoint.</param>
        /// <param name="connected">Whether this socket was accepted already connected.</param>
        /// <param name="connectTimeout">The maximum duration of an active-open attempt.</param>
        internal TcpSession(TcpSessionCache owner, long id, TcpClient client, IPEndPoint endpoint,
            bool connected, TimeSpan connectTimeout)
        {
            _owner = owner;
            Id = id;
            _client = client;
            Endpoint = endpoint;
            _connected = connected ? 1 : 0;
            _connectTimeout = connectTimeout;
            _idleTimeout = TimeSpan.FromTicks(Math.Max(TimeSpan.FromSeconds(30).Ticks, owner.Context.Options.RequestTimeout.Ticks * 4));
            _lifetime = CancellationTokenSource.CreateLinkedTokenSource(owner.Context.ShutdownToken);
            _token = _lifetime.Token;
            _ = _ready.Task.ContinueWith(completed =>
            {
                var ignored = completed.Exception;
            }, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }

        /// <summary>Connects when necessary, then continuously receives requests and responses.</summary>
        /// <returns>Completion after socket closure and response-slot cleanup.</returns>
        internal async Task RunAsync()
        {
            using var registration = _token.Register(CloseSocket);
            Exception failure = new IOException("The TCP session closed.");
            try
            {
                if (!IsConnected)
                {
                    _lifetime.CancelAfter(_connectTimeout);
                    await _client.ConnectAsync(Endpoint.Address, Endpoint.Port).ConfigureAwait(false);
                    Volatile.Write(ref _connected, 1);
                }
                _token.ThrowIfCancellationRequested();
                _client.NoDelay = true;
                var stream = _client.GetStream();
                _stream = stream;
                Touch();
                _ready.TrySetResult(true);
                while (!_token.IsCancellationRequested)
                {
                    var frame = await StreamFraming.ReadFrameAsync(stream, _readPrefix, _token).ConfigureAwait(false);
                    // The frame belongs to whoever takes it: the outstanding exchange or the request dispatcher. A response
                    // that nobody is waiting for is released here.
                    var taken = false;
                    try
                    {
                        Touch();
                        var kind = StreamFraming.ReadEnvelopeKind(frame.Memory);
                        bool response;
                        lock (_responseSync)
                        {
                            if (_owner.ResponseClassifier != null)
                            {
                                response = _owner.ResponseClassifier(frame.Memory);
                            }
                            else if (kind.HasValue)
                            {
                                response = (kind.Value & 0x80) != 0;
                            }
                            else
                            {
                                response = _response != null;
                            }
                            var isExpectedKind = !_expectedKind.HasValue || !kind.HasValue || kind == _expectedKind;
                            if (response && _response != null && isExpectedKind)
                            {
                                taken = _response.TrySetResult(frame);
                                // The peer owes nothing any more, even when the exchange was cancelled just before.
                                _response = null;
                            }
                        }
                        if (!response)
                        {
                            Interlocked.Increment(ref _incoming);
                            taken = true;
                            _owner.Dispatch(this, frame);
                        }
                    }
                    finally
                    {
                        if (!taken)
                        {
                            frame.Dispose();
                        }
                    }
                }
            }
            catch (Exception exception)
            {
                failure = exception;
                if (!_token.IsCancellationRequested)
                {
                    DHTLog.Write(_owner.Context.Logger, LogLevel.Debug, "TCP session closed: ", exception);
                }
            }
            finally
            {
                Stop();
                _ready.TrySetException(new IOException("TCP connection failed or closed.", failure));
                lock (_responseSync)
                {
                    _response?.TrySetException(new IOException("TCP response was interrupted.", failure));
                }
                _owner.Remove(this);
                _lifetime.Dispose();
            }
        }

        /// <summary>Serializes one outgoing request while the independent reader serves incoming frames.</summary>
        /// <remarks>
        /// Other requests may wait for the same connection, so cancelling a request that was sent does not close it. The next
        /// request is sent once the late response was discarded.
        /// </remarks>
        /// <param name="packet">The encrypted request.</param>
        /// <param name="cancellationToken">The caller and exchange budget.</param>
        /// <returns>The opaque response in the pooled frame it arrived in; the caller authenticates it and releases the frame.</returns>
        /// <exception cref="IOException">The connection closes before its response arrives.</exception>
        /// <exception cref="OperationCanceledException">The exchange is cancelled.</exception>
        internal async Task<PooledBuffer> ExchangeAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _outgoing);
            var entered = false;
            long? sentAt = null;
            var delivered = false;
            TaskCompletionSource<PooledBuffer>? response = null;
            TaskCompletionSource<PooledBuffer>? late = null;
            try
            {
                await _exchangeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
                entered = true;
                await TaskObserver.AwaitCancellableAsync(_ready.Task, cancellationToken).ConfigureAwait(false);
                response = new TaskCompletionSource<PooledBuffer>(TaskCreationOptions.RunContinuationsAsynchronously);
                TaskObserver.ObserveFault(response.Task);
                var kind = StreamFraming.ReadEnvelopeKind(packet);
                lock (_responseSync)
                {
                    if (IsClosed)
                    {
                        throw new IOException("The cached TCP session has closed.");
                    }
                    _expectedKind = kind.HasValue ? (byte?)(kind.Value | 0x80) : null;
                    _response = response;
                }
                var number = await SendAsync(packet, cancellationToken).ConfigureAwait(false);
                sentAt = Stopwatch.GetTimestamp();
                // Cancelling the slot directly avoids the extra completion source and race task of a generic wait.
                using var cancellation = cancellationToken.Register(
                    static state => ((TaskCompletionSource<PooledBuffer>)state!).TrySetCanceled(), response);
                var frame = await response.Task.ConfigureAwait(false);
                Interlocked.Exchange(ref _confirmedFrames, number);
                delivered = true;
                return frame;
            }
            catch (OperationCanceledException) when (sentAt.HasValue)
            {
                late = ExpectLateResponse();
                throw;
            }
            catch (OperationCanceledException) when (entered && response == null && Volatile.Read(ref _outgoing) > 1)
            {
                // Nothing was sent while the connection was being established, so the waiting requests can still use it.
                throw;
            }
            catch
            {
                if (response != null)
                {
                    // The frame may be incomplete, or the connection failed.
                    Abort();
                }
                else if (entered)
                {
                    Stop();
                }
                throw;
            }
            finally
            {
                if (late != null)
                {
                    _owner.Context.Tasks.Track(DiscardLateResponseAsync(late, sentAt!.Value));
                }
                else if (entered)
                {
                    lock (_responseSync)
                    {
                        _response = null;
                        _expectedKind = null;
                    }
                    if (!delivered && response != null && response.Task.IsCompletedSuccessfully)
                    {
                        // The reader filled the slot after this exchange had already failed, so nobody else releases the frame.
                        response.Task.Result.Dispose();
                    }
                    _exchangeGate.Release();
                }
                Interlocked.Decrement(ref _outgoing);
            }
        }

        /// <summary>Reserves the response slot for the response that a cancelled exchange no longer waits for.</summary>
        /// <returns>The reserved slot, or null when the response has already arrived or the connection has closed.</returns>
        private TaskCompletionSource<PooledBuffer>? ExpectLateResponse()
        {
            lock (_responseSync)
            {
                if (IsClosed || _response == null)
                {
                    return null;
                }
                var late = new TaskCompletionSource<PooledBuffer>(TaskCreationOptions.RunContinuationsAsynchronously);
                _response = late;
                return late;
            }
        }

        /// <summary>
        /// Holds back the next request until the response to a cancelled one was discarded, so that it cannot be mistaken for
        /// the response to the next one, and closes the connection when the peer stays silent for the request timeout.
        /// </summary>
        /// <param name="late">The slot reserved for the late response.</param>
        /// <param name="sentAt">
        /// The timestamp at which the request was sent; the time it waited before that says nothing about the peer.
        /// </param>
        /// <returns>Completion after the next request may be sent or the connection was closed.</returns>
        private async Task DiscardLateResponseAsync(TaskCompletionSource<PooledBuffer> late, long sentAt)
        {
            var remaining = _owner.Context.Options.RequestTimeout - ElapsedSince(sentAt);
            try
            {
                using var patience = new CancellationTokenSource(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero);
                using var expiry = patience.Token.Register(
                    static state => ((TaskCompletionSource<PooledBuffer>)state!).TrySetCanceled(), late);
                var frame = await late.Task.ConfigureAwait(false);
                frame.Dispose();
            }
            catch (Exception exception) when (exception is OperationCanceledException || exception is IOException)
            {
                Abort();
            }
            finally
            {
                lock (_responseSync)
                {
                    _response = null;
                    _expectedKind = null;
                }
                _exchangeGate.Release();
            }
        }

        /// <summary>Writes a complete frame without interleaving simultaneous requests and responses.</summary>
        /// <param name="packet">The encrypted request or response.</param>
        /// <param name="cancellationToken">The frame lifetime.</param>
        /// <returns>The number of frames sent so far including this one, after it is written.</returns>
        /// <exception cref="IOException">The connection has closed or writing fails.</exception>
        /// <exception cref="OperationCanceledException">The frame or connection is cancelled.</exception>
        internal async ValueTask<long> SendAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
        {
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _token);
            await _sendGate.WaitAsync(lifetime.Token).ConfigureAwait(false);
            try
            {
                if (IsClosed)
                {
                    throw new IOException("The TCP session has closed.");
                }
                // The peer may receive a part of the frame before the write completes.
                var number = Interlocked.Increment(ref _sentFrames);
                await StreamFraming.WriteFrameAsync(_stream!, _writePrefix, packet, lifetime.Token).ConfigureAwait(false);
                Touch();
                return number;
            }
            finally
            {
                _sendGate.Release();
            }
        }

        /// <summary>Releases the incoming activity marker after dispatch or rejection.</summary>
        internal void CompleteIncoming()
        {
            Interlocked.Decrement(ref _incoming);
        }

        /// <summary>Renews the finite idle lifetime after a complete read or write.</summary>
        private void Touch()
        {
            Interlocked.Exchange(ref _lastActivity, Stopwatch.GetTimestamp());
            if (!IsClosed)
            {
                _lifetime.CancelAfter(_idleTimeout);
            }
        }

        /// <summary>Closes the socket promptly and cancels the read loop.</summary>
        internal void Stop()
        {
            if (Interlocked.Exchange(ref _closed, 1) == 0)
            {
                _lifetime.Cancel();
                CloseSocket();
            }
        }

        /// <summary>Closes a connection whose peer is silent or that can no longer carry complete frames.</summary>
        private void Abort()
        {
            _hasFailed = true;
            Stop();
        }

        /// <summary>
        /// Closes the socket, and resets the connection unless the peer may still be waiting for something this side sent. The
        /// system keeps the endpoints of a connection that this side ended in an orderly way busy for up to some minutes. Since
        /// every connection starts at the listening port, some systems refuse to connect to the peer again during that time.
        /// </summary>
        private void CloseSocket()
        {
            var hasPeerReadAll = Interlocked.Read(ref _sentFrames) == Interlocked.Read(ref _confirmedFrames);
            var hasPeerGivenUp = ElapsedSince(LastActivity) >= _owner.Context.Options.RequestTimeout;
            if (_hasFailed || hasPeerReadAll || hasPeerGivenUp)
            {
                SocketSetup.Reset(_client);
            }
            _client.Dispose();
        }

        /// <summary>Measures the time since a timestamp.</summary>
        /// <param name="timestamp">The earlier monotonic timestamp.</param>
        /// <returns>The elapsed time.</returns>
        private static TimeSpan ElapsedSince(long timestamp)
        {
            return TimeSpan.FromSeconds((double)(Stopwatch.GetTimestamp() - timestamp) / Stopwatch.Frequency);
        }
    }
}
