using System;
using System.Collections.Generic;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>
    /// One distance bucket of the default routing table: its contacts, and as many verified replacements that found it full and
    /// take the places of contacts that expire or fail.
    /// </summary>
    /// <remarks>Instances are not synchronized.</remarks>
    internal sealed class RoutingBucket
    {
        /// <summary>The failures in a row after which a contact is removed.</summary>
        private const int MaxConsecutiveFailures = 3;
        /// <summary>The most contacts, and the most replacements.</summary>
        private readonly int _capacity;
        /// <summary>The most contacts, and the most replacements, from one globally routed network.</summary>
        private readonly int _maxPerNetwork;
        /// <summary>Checks whether the whole table may hold another contact from the network of an address.</summary>
        private readonly Func<IPAddress, bool> _hasTableRoom;
        /// <summary>The contacts, the most recently observed last.</summary>
        private readonly List<RoutingEntry> _entries;
        /// <summary>The replacements, which are never returned as lookup hops, the most recently verified last.</summary>
        private readonly List<RoutingEntry> _replacements = new List<RoutingEntry>();

        /// <summary>Gets the contacts without the replacements.</summary>
        internal IReadOnlyList<RoutingEntry> Entries => _entries;
        /// <summary>Gets whether the bucket has no free place.</summary>
        private bool IsFull => _entries.Count >= _capacity;

        /// <summary>Creates an empty bucket.</summary>
        /// <param name="capacity">The most contacts, and the most replacements.</param>
        /// <param name="maxPerNetwork">The most contacts, and the most replacements, from one globally routed network.</param>
        /// <param name="hasTableRoom">Checks whether the whole table may hold another contact from the network of an address.</param>
        internal RoutingBucket(int capacity, int maxPerNetwork, Func<IPAddress, bool> hasTableRoom)
        {
            _capacity = capacity;
            _maxPerNetwork = maxPerNetwork;
            _hasTableRoom = hasTableRoom;
            _entries = new List<RoutingEntry>(capacity);
        }

        /// <summary>
        /// Refreshes a known contact, or admits a new one that was observed at an endpoint. A full bucket admits it in place of the
        /// contact that failed most often in a row, or keeps it as a replacement while no contact has failures.
        /// </summary>
        /// <param name="contact">The unexpired contact.</param>
        /// <param name="observed">The endpoint that answered, or null to refresh a known contact only.</param>
        internal void Observe(DHTContact contact, DHTEndpoint? observed)
        {
            var position = IndexOf(_entries, contact.NodeId);
            if (position >= 0)
            {
                var renewed = _entries[position].Renew(contact, observed);
                _entries.RemoveAt(position);
                _entries.Add(renewed);
            }
            else if (observed == null)
            {
                RenewReplacement(contact);
            }
            DropExpired();
            if (position < 0 && observed != null)
            {
                Admit(contact, observed);
            }
            Refill();
        }

        /// <summary>Counts a failure of a contact and replaces it after three in a row; a failing replacement is forgotten at once.</summary>
        /// <param name="nodeId">The node identifier.</param>
        internal void ReportFailure(string nodeId)
        {
            var position = IndexOf(_entries, nodeId);
            if (position < 0)
            {
                TakeReplacement(nodeId);
                return;
            }
            _entries[position].Failures++;
            if (_entries[position].Failures >= MaxConsecutiveFailures)
            {
                _entries.RemoveAt(position);
                DropExpired();
                Refill();
            }
        }

        /// <summary>Replaces the contacts whose lease ended.</summary>
        internal void RemoveExpired()
        {
            if (DropExpired())
            {
                Refill();
            }
        }

        /// <summary>Counts the contacts whose admission address shares a network with an address.</summary>
        /// <param name="address">The address.</param>
        /// <returns>The count without replacements.</returns>
        internal int CountNetwork(IPAddress address)
        {
            return CountNetwork(_entries, address);
        }

        /// <summary>Admits a node that is not among the contacts, or keeps it as a replacement.</summary>
        /// <param name="contact">The contact.</param>
        /// <param name="observed">The endpoint that answered.</param>
        private void Admit(DHTContact contact, DHTEndpoint observed)
        {
            var replacement = TakeReplacement(contact.NodeId);
            var entry = replacement?.Renew(contact, observed) ?? new RoutingEntry(contact, observed);
            var displaced = IsFull ? MostFailed() : null;
            var hasPlace = !IsFull || displaced != null;
            if (hasPlace && HasNetworkRoom(entry.Address))
            {
                if (displaced != null)
                {
                    _entries.Remove(displaced);
                }
                _entries.Add(entry);
            }
            else if (!hasPlace || replacement != null)
            {
                AddReplacement(entry);
            }
        }

        /// <summary>Keeps a verified contact as the newest replacement and forgets the oldest one it has no room beside.</summary>
        /// <param name="entry">The entry.</param>
        private void AddReplacement(RoutingEntry entry)
        {
            var isNetworkFull = NetworkScope.IsDiversityLimited(entry.Address) && CountNetwork(_replacements, entry.Address) >= _maxPerNetwork;
            if (isNetworkFull)
            {
                _replacements.RemoveAt(_replacements.FindIndex(other => NetworkScope.SameNetwork(other.Address, entry.Address)));
            }
            else if (_replacements.Count >= _capacity)
            {
                _replacements.RemoveAt(0);
            }
            _replacements.Add(entry);
        }

        /// <summary>
        /// Gives free places to the most recently verified replacements whose network has room. They may have gone offline since,
        /// so the first failure removes them again, unless they answered before.
        /// </summary>
        private void Refill()
        {
            for (var index = _replacements.Count - 1; index >= 0 && !IsFull; index--)
            {
                var replacement = _replacements[index];
                if (HasNetworkRoom(replacement.Address))
                {
                    _replacements.RemoveAt(index);
                    replacement.Failures = MaxConsecutiveFailures - 1;
                    _entries.Insert(0, replacement);
                }
            }
        }

        /// <summary>Removes the contacts and replacements whose lease ended.</summary>
        /// <returns>Whether a contact was removed, whose place is free now.</returns>
        private bool DropExpired()
        {
            _replacements.RemoveAll(entry => entry.Contact.IsExpired);
            return _entries.RemoveAll(entry => entry.Contact.IsExpired) > 0;
        }

        /// <summary>Updates the contact of a replacement, which stays as old as its last proven endpoint.</summary>
        /// <param name="contact">The contact.</param>
        private void RenewReplacement(DHTContact contact)
        {
            var position = IndexOf(_replacements, contact.NodeId);
            if (position >= 0)
            {
                _replacements[position] = _replacements[position].Renew(contact, null);
            }
        }

        /// <summary>Removes a node from the replacements.</summary>
        /// <param name="nodeId">The node identifier.</param>
        /// <returns>The removed entry, or null when the node is no replacement.</returns>
        private RoutingEntry? TakeReplacement(string nodeId)
        {
            var position = IndexOf(_replacements, nodeId);
            if (position < 0)
            {
                return null;
            }
            var entry = _replacements[position];
            _replacements.RemoveAt(position);
            return entry;
        }

        /// <summary>Finds the contact that failed most often in a row.</summary>
        /// <returns>The contact's entry, or null when no contact has failures.</returns>
        private RoutingEntry? MostFailed()
        {
            RoutingEntry? worst = null;
            foreach (var entry in _entries)
            {
                if (entry.Failures > (worst?.Failures ?? 0))
                {
                    worst = entry;
                }
            }
            return worst;
        }

        /// <summary>Checks the per-bucket and per-table network limits for another contact.</summary>
        /// <param name="address">The admission address.</param>
        /// <returns>Whether the network may add another contact.</returns>
        private bool HasNetworkRoom(IPAddress address)
        {
            return !NetworkScope.IsDiversityLimited(address) || (CountNetwork(_entries, address) < _maxPerNetwork && _hasTableRoom(address));
        }

        /// <summary>Finds a node in a list.</summary>
        /// <param name="entries">The contacts or the replacements.</param>
        /// <param name="nodeId">The node identifier.</param>
        /// <returns>The position, or minus one.</returns>
        private static int IndexOf(List<RoutingEntry> entries, string nodeId)
        {
            for (var index = 0; index < entries.Count; index++)
            {
                if (entries[index].Contact.NodeId == nodeId)
                {
                    return index;
                }
            }
            return -1;
        }

        /// <summary>Counts the entries whose admission address shares a network with an address.</summary>
        /// <param name="entries">The contacts or the replacements.</param>
        /// <param name="address">The address.</param>
        /// <returns>The count.</returns>
        private static int CountNetwork(List<RoutingEntry> entries, IPAddress address)
        {
            var count = 0;
            foreach (var entry in entries)
            {
                if (NetworkScope.SameNetwork(entry.Address, address))
                {
                    count++;
                }
            }
            return count;
        }
    }
}
