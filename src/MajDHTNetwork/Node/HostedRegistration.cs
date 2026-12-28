using System.Collections.Generic;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Owns a registrant's mutable lease and bounded transport inboxes with this Traversal node.</summary>
    internal sealed class HostedRegistration
    {
        /// <summary>Gets or sets the latest signed registrant contact.</summary>
        internal DHTContact Peer { get; set; }
        /// <summary>Gets the at most two independently observed transport bindings.</summary>
        internal Dictionary<DHTTransport, ObservedRoute> Bindings { get; } = new Dictionary<DHTTransport, ObservedRoute>();
        /// <summary>The pending TCP introductions.</summary>
        private readonly Queue<PunchInvitation> _tcp = new Queue<PunchInvitation>();
        /// <summary>The pending UDP introductions.</summary>
        private readonly Queue<PunchInvitation> _udp = new Queue<PunchInvitation>();

        /// <summary>Creates a registrant without bindings.</summary>
        /// <param name="peer">The authenticated contact.</param>
        internal HostedRegistration(DHTContact peer)
        {
            Peer = peer;
        }

        /// <summary>Gets the bounded inbox for one transport.</summary>
        /// <param name="transport">The transport whose inbox is needed.</param>
        /// <returns>The corresponding introduction queue.</returns>
        internal Queue<PunchInvitation> Inbox(DHTTransport transport)
        {
            return transport == DHTTransport.Tcp ? _tcp : _udp;
        }
    }
}
