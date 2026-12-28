using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Owns one cancellable probe and its incoming success signal.</summary>
    internal sealed class PunchSession
    {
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
    }
}
