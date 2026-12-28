using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Transport
{
    /// <summary>Owns the bounded set of reusable TCP sessions and the preferred session of each remote endpoint.</summary>
    internal sealed class TcpSessionCache
    {
        /// <summary>Serializes TCP session cache updates.</summary>
        private readonly object _sessionSync = new object();
        /// <summary>All live TCP sessions, including accepted simultaneous connections.</summary>
        private readonly Dictionary<long, TcpSession> _sessions = new Dictionary<long, TcpSession>();
        /// <summary>The preferred live session for each exact remote endpoint.</summary>
        private readonly Dictionary<IPEndPoint, TcpSession> _sessionsByEndpoint = new Dictionary<IPEndPoint, TcpSession>();
        /// <summary>The sequence that identifies sessions.</summary>
        private long _sequence;
        /// <summary>The dispatcher of received requests.</summary>
        private readonly Action<TcpSession, PooledBuffer> _dispatch;
        /// <summary>Gets the shared transport state.</summary>
        internal SocketTransportContext Context { get; }
        /// <summary>Gets the optional response-bit classifier for alternate envelope encodings.</summary>
        internal Func<ReadOnlyMemory<byte>, bool>? ResponseClassifier { get; }

        /// <summary>Creates an empty cache.</summary>
        /// <param name="context">The shared transport state.</param>
        /// <param name="dispatch">Takes ownership of each received request frame together with its session.</param>
        /// <param name="responseClassifier">An optional response-bit classifier.</param>
        internal TcpSessionCache(SocketTransportContext context, Action<TcpSession, PooledBuffer> dispatch,
            Func<ReadOnlyMemory<byte>, bool>? responseClassifier)
        {
            Context = context;
            _dispatch = dispatch;
            ResponseClassifier = responseClassifier;
        }

        /// <summary>Finds a live pinned session or actively opens one from the listener's local port.</summary>
        /// <param name="endpoint">The exact remote endpoint.</param>
        /// <param name="local">The bound listener endpoint of the address family to connect from, or null without a listener.</param>
        /// <param name="connectTimeout">The maximum lifetime of a connecting socket.</param>
        /// <returns>A cached or newly connecting session.</returns>
        /// <exception cref="IOException">The bounded cache is busy.</exception>
        /// <exception cref="SocketException">The reusable source endpoint cannot bind.</exception>
        /// <exception cref="OperationCanceledException">The transport has stopped.</exception>
        internal TcpSession GetOrConnect(IPEndPoint endpoint, IPEndPoint? local, TimeSpan connectTimeout)
        {
            lock (_sessionSync)
            {
                Context.ShutdownToken.ThrowIfCancellationRequested();
                if (_sessionsByEndpoint.TryGetValue(endpoint, out var existing) && !existing.IsClosed)
                {
                    return existing;
                }
                if (!MakeRoomLocked())
                {
                    throw new IOException("The bounded TCP session cache is busy.");
                }
                var client = new TcpClient(endpoint.AddressFamily);
                try
                {
                    if (local != null)
                    {
                        SocketSetup.DisableDualMode(client.Client);
                        SocketSetup.ConfigureReusableTcp(client.Client);
                        client.Client.Bind(local);
                    }
                    return AddLocked(client, endpoint, false, connectTimeout);
                }
                catch
                {
                    client.Dispose();
                    throw;
                }
            }
        }

        /// <summary>Retains an accepted connection unless the transport stopped or the bounded cache is busy.</summary>
        /// <param name="client">The accepted socket, transferred to the session only on success.</param>
        /// <param name="endpoint">The immutable remote endpoint.</param>
        /// <returns>Whether a session took ownership of the socket.</returns>
        internal bool TryAccept(TcpClient client, IPEndPoint endpoint)
        {
            lock (_sessionSync)
            {
                if (Context.ShutdownToken.IsCancellationRequested || !MakeRoomLocked())
                {
                    return false;
                }
                AddLocked(client, endpoint, true, Context.Options.RequestTimeout);
                return true;
            }
        }

        /// <summary>Hands a received request to the transport's dispatcher.</summary>
        /// <param name="session">The session that received the request.</param>
        /// <param name="request">The received encrypted envelope, owned by the dispatcher afterwards.</param>
        internal void Dispatch(TcpSession session, PooledBuffer request)
        {
            _dispatch(session, request);
        }

        /// <summary>Removes a closed or evicted session without discarding a replacement connection.</summary>
        /// <param name="session">The session relinquishing its cache entry.</param>
        internal void Remove(TcpSession session)
        {
            lock (_sessionSync)
            {
                _sessions.Remove(session.Id);
                if (_sessionsByEndpoint.TryGetValue(session.Endpoint, out var existing) && ReferenceEquals(existing, session))
                {
                    _sessionsByEndpoint.Remove(session.Endpoint);
                    foreach (var candidate in _sessions.Values)
                    {
                        if (!candidate.IsClosed && candidate.Endpoint.Equals(session.Endpoint))
                        {
                            _sessionsByEndpoint[session.Endpoint] = candidate;
                            break;
                        }
                    }
                }
            }
        }

        /// <summary>Closes every retained session.</summary>
        internal void StopAll()
        {
            lock (_sessionSync)
            {
                foreach (var session in new List<TcpSession>(_sessions.Values))
                {
                    session.Stop();
                }
            }
        }

        /// <summary>Adds and starts a session.</summary>
        /// <param name="client">The accepted or newly bound socket transferred to the session.</param>
        /// <param name="endpoint">The immutable pinned destination.</param>
        /// <param name="connected">Whether the socket was accepted already connected.</param>
        /// <param name="connectTimeout">The active-open attempt budget.</param>
        /// <returns>The owned live session.</returns>
        /// <remarks>The caller must hold the session cache lock.</remarks>
        private TcpSession AddLocked(TcpClient client, IPEndPoint endpoint, bool connected, TimeSpan connectTimeout)
        {
            var id = Interlocked.Increment(ref _sequence);
            var session = new TcpSession(this, id, client, endpoint, connected, connectTimeout);
            _sessions.Add(id, session);
            if (!_sessionsByEndpoint.TryGetValue(endpoint, out var existing) || existing.IsClosed
                || (connected && !existing.IsConnected))
            {
                _sessionsByEndpoint[endpoint] = session;
            }
            Context.Tasks.Track(session.RunAsync());
            return session;
        }

        /// <summary>Evicts one idle connection when the bounded session cache is full.</summary>
        /// <returns>Whether a new socket may be retained.</returns>
        /// <remarks>The caller must hold the session cache lock.</remarks>
        private bool MakeRoomLocked()
        {
            if (_sessions.Count < Context.Options.MaxConcurrentRequests)
            {
                return true;
            }
            TcpSession? oldest = null;
            foreach (var session in _sessions.Values)
            {
                if (session.IsClosed || (session.IsIdle && (oldest == null || session.LastActivity < oldest.LastActivity)))
                {
                    oldest = session;
                    if (session.IsClosed)
                    {
                        break;
                    }
                }
            }
            if (oldest == null)
            {
                return false;
            }
            Remove(oldest);
            oldest.Stop();
            return true;
        }
    }
}
