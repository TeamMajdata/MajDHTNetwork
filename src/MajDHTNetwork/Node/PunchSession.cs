using System;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Owns one cancellable probe and its incoming success signal.</summary>
    internal sealed class PunchSession
    {
        /// <summary>The endpoint of a reverse connection awaiting confirmation; guarded by the node state lock.</summary>
        private IPEndPoint? _reverseEndpoint;
        /// <summary>The cancellation of the outgoing probe in flight; guarded by the node state lock.</summary>
        private CancellationTokenSource? _attempt;
        /// <summary>Gets the authenticated introduction.</summary>
        internal PunchInvitation Invitation { get; }
        /// <summary>Gets the signal set only by an authenticated matching direct probe.</summary>
        internal TaskCompletionSource<bool> Success { get; } = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        /// <summary>Gets or sets the retained probe task.</summary>
        internal Task<bool> Work { get; set; } = Task.FromResult(false);

        /// <summary>Creates a pending direct probe.</summary>
        /// <param name="invitation">The authenticated ticket.</param>
        internal PunchSession(PunchInvitation invitation)
        {
            Invitation = invitation;
        }

        /// <summary>Starts one outgoing probe and chooses where it goes.</summary>
        /// <param name="attempt">The cancellation of the probe, which must outlive <see cref="EndAttemptLocked"/>.</param>
        /// <returns>The endpoint of the latest reverse connection, or the introduced endpoint without one.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal IPEndPoint BeginAttemptLocked(CancellationTokenSource attempt)
        {
            _attempt = attempt;
            return _reverseEndpoint ?? Invitation.Endpoint;
        }

        /// <summary>Forgets the cancellation of a finished probe before its owner disposes it.</summary>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void EndAttemptLocked()
        {
            _attempt = null;
        }

        /// <summary>Directs the next probe at a reverse connection and abandons the probe in flight to another endpoint.</summary>
        /// <param name="endpoint">The privately owned source endpoint of the authenticated inbound probe.</param>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal void OfferReverseEndpointLocked(IPEndPoint endpoint)
        {
            if (endpoint.Equals(_reverseEndpoint))
            {
                return;
            }
            _reverseEndpoint = endpoint;
            // The timer cancels on another thread, so the abandoned probe never continues inside the caller's state lock.
            _attempt?.CancelAfter(TimeSpan.Zero);
        }
    }
}
