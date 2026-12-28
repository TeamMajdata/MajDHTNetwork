using Microsoft.Extensions.Logging;
using System.Threading;

#nullable enable

namespace MajDHTNetwork.Transport
{
    /// <summary>Holds what the parts of one transport share: its options, diagnostics, shutdown token and tracked work.</summary>
    internal sealed class SocketTransportContext
    {
        /// <summary>Gets the immutable node options.</summary>
        internal DHTNodeOptions Options { get; }
        /// <summary>Gets the isolated diagnostic sink.</summary>
        internal ILogger Logger { get; }
        /// <summary>Gets the stable shutdown token, available after resource disposal.</summary>
        internal CancellationToken ShutdownToken { get; }
        /// <summary>Gets the live handlers, exchanges and session loops.</summary>
        internal TaskTracker Tasks { get; }

        /// <summary>Associates the shared state of one transport.</summary>
        /// <param name="options">The validated options snapshot.</param>
        /// <param name="logger">The diagnostic sink.</param>
        /// <param name="shutdownToken">The token cancelled when the transport stops.</param>
        internal SocketTransportContext(DHTNodeOptions options, ILogger logger, CancellationToken shutdownToken)
        {
            Options = options;
            Logger = logger;
            ShutdownToken = shutdownToken;
            Tasks = new TaskTracker(logger);
        }
    }
}
