using System.IO;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>Reports that an authenticated peer answered a request with a rejection, so the peer itself is reachable.</summary>
    public sealed class RequestRejectedException : IOException
    {
        /// <summary>Creates the exception.</summary>
        public RequestRejectedException()
            : base("The authenticated peer rejected the request.")
        {
        }
    }
}
