using System.IO;

#nullable enable

namespace MajDHTNetwork.Transport
{
    /// <summary>Reports that an exchange could not start because this node already has too many in flight; it says nothing about the peer.</summary>
    internal sealed class OutgoingLimitException : IOException
    {
        /// <summary>Creates the exception.</summary>
        internal OutgoingLimitException()
            : base("The bounded outgoing exchange limit was reached.")
        {
        }
    }
}
