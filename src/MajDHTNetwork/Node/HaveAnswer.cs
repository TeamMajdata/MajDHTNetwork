using System;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>The outcome of asking one peer which blocks of content it has: either an answer or a failure.</summary>
    internal readonly struct HaveAnswer
    {
        /// <summary>Gets the authenticated answer, or null when the peer failed.</summary>
        internal HaveResponse? Response { get; }
        /// <summary>Gets the failure, or null when the peer answered.</summary>
        internal Exception? Failure { get; }
        /// <summary>
        /// Gets the endpoint that answered, or null when the peer failed or when only this node can use the path to it.
        /// </summary>
        internal DHTEndpoint? Endpoint { get; }

        /// <summary>Records an answer.</summary>
        /// <param name="response">The authenticated answer.</param>
        /// <param name="endpoint">The endpoint that answered, or null when only this node can use the path to the peer.</param>
        internal HaveAnswer(HaveResponse response, DHTEndpoint? endpoint)
        {
            Endpoint = endpoint;
            Response = response;
            Failure = null;
        }

        /// <summary>Records a failure.</summary>
        /// <param name="failure">The failure.</param>
        internal HaveAnswer(Exception failure)
        {
            Endpoint = null;
            Response = null;
            Failure = failure;
        }
    }
}
