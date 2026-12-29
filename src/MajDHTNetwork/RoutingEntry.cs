using System.Collections.Generic;
using System.Net;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>Associates a contact with the endpoints this node observed for it and the address that admitted it.</summary>
    internal sealed class RoutingEntry
    {
        /// <summary>Gets the contact at its observed endpoints.</summary>
        internal DHTPeer Peer { get; }
        /// <summary>Gets the newest contact.</summary>
        internal DHTContact Contact => Peer.Contact;
        /// <summary>Gets the address of the first observation, which counts towards the network limits.</summary>
        internal IPAddress Address { get; }
        /// <summary>Gets or sets the failures since the contact last answered at an observed endpoint.</summary>
        internal int Failures { get; set; }

        /// <summary>Creates an entry without failures for a contact observed for the first time.</summary>
        /// <param name="contact">The contact.</param>
        /// <param name="observed">The observed endpoint.</param>
        internal RoutingEntry(DHTContact contact, DHTEndpoint observed) : this(contact, new[] { observed }, observed.NetworkAddress)
        {
        }

        /// <summary>Creates an entry without failures.</summary>
        /// <param name="contact">The contact.</param>
        /// <param name="endpoints">The observed endpoints.</param>
        /// <param name="address">The admission address.</param>
        private RoutingEntry(DHTContact contact, IReadOnlyList<DHTEndpoint> endpoints, IPAddress address)
        {
            Peer = new DHTPeer(contact, endpoints);
            Address = address;
        }

        /// <summary>Combines the entry with a later observation of the same node.</summary>
        /// <param name="contact">The contact, which only counts if it is not older than the known one.</param>
        /// <param name="observed">The endpoint that answered, which clears the failures, or null when none was proven.</param>
        /// <returns>The entry with the newest contact and the merged endpoints.</returns>
        internal RoutingEntry Renew(DHTContact contact, DHTEndpoint? observed)
        {
            var newest = Contact.Sequence > contact.Sequence ? Contact : contact;
            var endpoints = observed == null ? Peer.Endpoints : DHTPeer.Merge(Peer.Endpoints, observed);
            return new RoutingEntry(newest, endpoints, Address)
            {
                Failures = observed == null ? Failures : 0
            };
        }
    }
}
