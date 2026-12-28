using System;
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

        /// <summary>Checks whether a request failed only because this node has too many exchanges in flight.</summary>
        /// <param name="failure">The failure of the request, which may wrap the failure of its last route.</param>
        /// <returns>Whether the failure says nothing about the peer.</returns>
        internal static bool Explains(Exception failure)
        {
            return failure is OutgoingLimitException || failure.InnerException is OutgoingLimitException;
        }
    }
}
