using System;
using System.Net;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>The result of a <see cref="TraversalAction.Register"/> request.</summary>
    public readonly struct TraversalPollResponse
    {
        /// <summary>Gets the endpoint the Traversal node observed for the requester on the request's transport.</summary>
        public IPEndPoint Observed { get; }
        /// <summary>Gets the introduction queued for the requester, or null when none is pending.</summary>
        public TraversalIntroduction? Introduction { get; }

        /// <summary>Creates a poll result.</summary>
        /// <param name="observed">The observed requester endpoint.</param>
        /// <param name="introduction">The pending introduction, or null.</param>
        /// <exception cref="ArgumentNullException">The observed endpoint is null.</exception>
        public TraversalPollResponse(IPEndPoint observed, TraversalIntroduction? introduction)
        {
            Observed = observed ?? throw new ArgumentNullException(nameof(observed));
            Introduction = introduction;
        }
    }
}
