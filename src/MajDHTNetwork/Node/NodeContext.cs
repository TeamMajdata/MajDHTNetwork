using Microsoft.Extensions.Logging;
using System;
using System.Diagnostics;
using System.Threading;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds what every component of one node shares: its options, identity, state lock, lifetime and diagnostics.</summary>
    internal sealed class NodeContext
    {
        /// <summary>The source of the node shutdown token.</summary>
        private readonly CancellationTokenSource _lifetime = new CancellationTokenSource();
        /// <summary>Measures the time since the node was created.</summary>
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        /// <summary>Tracks whether this single-use node has started.</summary>
        private volatile bool _started;
        /// <summary>Tracks whether the node has stopped permanently.</summary>
        private volatile bool _stopped;
        /// <summary>Gets the validated immutable configuration snapshot.</summary>
        internal DHTNodeOptions Options { get; }
        /// <summary>Gets the caller-supplied or generated node identity.</summary>
        internal DHTIdentity Identity { get; }
        /// <summary>Gets the lock that serializes the state and in-memory index updates of every component of the node.</summary>
        internal object Gate { get; } = new object();
        /// <summary>Gets the node shutdown token, also linked to all public operations.</summary>
        internal CancellationToken Lifetime => _lifetime.Token;
        /// <summary>Gets the node's stable public identity fingerprint.</summary>
        internal string NodeId => Identity.NodeId;
        /// <summary>Gets the time since the node was created, which never runs backwards.</summary>
        internal TimeSpan Uptime => _clock.Elapsed;
        /// <summary>Gets whether the node has started.</summary>
        internal bool IsStarted => _started;
        /// <summary>Gets whether the node has stopped permanently.</summary>
        internal bool IsStopped => _stopped;
        /// <summary>Gets whether the node has started and neither stopped nor lost its lifetime.</summary>
        internal bool IsRunning => _started && !_stopped && !_lifetime.IsCancellationRequested;

        /// <summary>Creates the shared state of an unstarted node.</summary>
        /// <param name="options">The validated options snapshot.</param>
        /// <param name="identity">The node identity.</param>
        internal NodeContext(DHTNodeOptions options, DHTIdentity identity)
        {
            Options = options;
            Identity = identity;
        }

        /// <summary>Gets the alternate wire transport.</summary>
        /// <param name="transport">The first transport.</param>
        /// <returns>The other transport.</returns>
        internal static DHTTransport OtherTransport(DHTTransport transport)
        {
            return transport == DHTTransport.Tcp ? DHTTransport.Udp : DHTTransport.Tcp;
        }

        /// <summary>Marks the node as started.</summary>
        internal void MarkStarted()
        {
            _started = true;
        }

        /// <summary>Marks the node as permanently stopped and cancels its lifetime.</summary>
        internal void Stop()
        {
            _stopped = true;
            _lifetime.Cancel();
        }

        /// <summary>Cancels the node lifetime without marking the node as stopped.</summary>
        internal void CancelLifetime()
        {
            _lifetime.Cancel();
        }

        /// <summary>Rejects operations outside the running node lifetime.</summary>
        /// <exception cref="InvalidOperationException">The node is unstarted or stopped.</exception>
        internal void EnsureRunning()
        {
            lock (Gate)
            {
                if (!IsRunning)
                {
                    throw new InvalidOperationException("The node is not running.");
                }
            }
        }

        /// <summary>Links an operation to explicit cancellation and the node lifetime.</summary>
        /// <param name="token">The caller cancellation token.</param>
        /// <returns>A caller-disposed linked cancellation source.</returns>
        internal CancellationTokenSource OperationCancellation(CancellationToken token)
        {
            EnsureRunning();
            return CancellationTokenSource.CreateLinkedTokenSource(token, Lifetime);
        }

        /// <summary>Writes structured diagnostics through the configured standard logger.</summary>
        /// <param name="level">The severity.</param>
        /// <param name="message">The static operation context.</param>
        /// <param name="failure">An optional failure whose type is logged without private exception text.</param>
        internal void Log(LogLevel level, string message, Exception? failure = null)
        {
            DHTLog.Write(Options.Logger, level, message, failure);
        }

        /// <summary>Checks whether a contact proves the identity work this node requires.</summary>
        /// <param name="contact">The contact.</param>
        /// <returns>Whether the contact's proof of work reaches <see cref="DHTNodeOptions.IdentityWorkBits"/>.</returns>
        internal bool HasRequiredWork(DHTContact contact)
        {
            return Options.IdentityWorkBits == 0 || contact.IdentityWork >= Options.IdentityWorkBits;
        }
    }
}
