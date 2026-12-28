using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds the signed records, retained revisions, provider claims and local content trees within their quotas.</summary>
    internal sealed class ContentIndex
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed local contact and the evidence it is built from.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The maximum provider claims per file from one globally routed network.</summary>
        internal const int MaxProvidersPerNetwork = 3;
        /// <summary>The signed records keyed by canonical lookup key.</summary>
        private readonly Dictionary<string, DHTRecord> _records = new Dictionary<string, DHTRecord>();
        /// <summary>The bounded revision high-water marks retained through the maximum publication lease.</summary>
        private readonly Dictionary<string, (DHTRecord Record, DateTimeOffset RetainUntil)> _revisions = new Dictionary<string, (DHTRecord, DateTimeOffset)>();
        /// <summary>The bounded provider claims indexed by whole-file hash.</summary>
        private readonly Dictionary<string, Dictionary<string, ProviderClaim>> _providers = new Dictionary<string, Dictionary<string, ProviderClaim>>();
        /// <summary>The locally available Merkle trees indexed by file hash and block size.</summary>
        private readonly Dictionary<string, LocalContent> _contents = new Dictionary<string, LocalContent>();
        /// <summary>
        /// The Merkle leaves of every tree in <see cref="_contents"/>, kept in step with it by
        /// <see cref="SetLocalContentLocked"/> and <see cref="RemoveLocalContentLocked"/>, so registering content checks the
        /// leaf quota without walking every tree; that walk made registering N contents quadratic under the index lock.
        /// </summary>
        private long _localLeaves;
        /// <summary>
        /// The revision and <see cref="Stopwatch"/> timestamp with which each record last reached a remote replica, keyed by
        /// canonical lookup key, so maintenance does not reannounce a record that a publication, import, renewal or an
        /// earlier maintenance pass announced less than one <see cref="DHTNodeOptions.RepublishInterval"/> ago, and knows how
        /// long a reannouncement may yield to publications. Entries leave with their records.
        /// </summary>
        private readonly Dictionary<string, (long Revision, long Timestamp)> _announced = new Dictionary<string, (long, long)>();
        /// <summary>
        /// The shortest interval between two opportunistic prunes of the index, in <see cref="Stopwatch"/> ticks. A prune
        /// walks every record, revision, provider claim and local tree, so pruning on every cached record made a node with
        /// many records quadratic; postponing the walk is safe because every reader checks expiry itself and the quota
        /// checks prune before refusing.
        /// </summary>
        private static readonly long s_pruneInterval = Stopwatch.Frequency;
        /// <summary>The <see cref="Stopwatch"/> timestamp of the last prune, which lets the hot paths prune at most once per interval.</summary>
        private long _lastPrune = Stopwatch.GetTimestamp() - s_pruneInterval;

        /// <summary>Creates an empty index.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="contact">The signed local contact and the evidence it is built from.</param>
        internal ContentIndex(NodeContext context, LocalContactState contact)
        {
            _context = context;
            _contact = contact;
        }

        /// <summary>Finds the unexpired record of a key.</summary>
        /// <param name="key">The canonical lookup key.</param>
        /// <returns>The record, or null when none is held or its lease ended.</returns>
        internal DHTRecord? FindLiveRecord(string key)
        {
            lock (_context.Gate)
            {
                return _records.TryGetValue(key, out var record) && !record.IsExpired ? record : null;
            }
        }

        /// <summary>Finds the record that set the retained revision of a key, which can outlive its lease.</summary>
        /// <param name="key">The canonical lookup key.</param>
        /// <returns>The record, or null when no revision is retained.</returns>
        internal DHTRecord? FindRetainedRecord(string key)
        {
            lock (_context.Gate)
            {
                return _revisions.TryGetValue(key, out var retained) ? retained.Record : null;
            }
        }

        /// <summary>Finds the local tree of an exact signed content geometry.</summary>
        /// <param name="record">The signed content geometry.</param>
        /// <returns>The authentication tree, or null when the geometry is not registered locally.</returns>
        internal MerkleTree? FindLocalTree(DHTRecord record)
        {
            lock (_context.Gate)
            {
                return _contents.TryGetValue(record.ContentId, out var content) && content.Record.SameContent(record) ? content.Tree : null;
            }
        }

        /// <summary>Checks whether content with the same file hash and block size is registered locally.</summary>
        /// <param name="record">The signed content geometry.</param>
        /// <returns>Whether a local tree is held for the geometry identifier.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        internal bool HasContentLocked(DHTRecord record)
        {
            return _contents.ContainsKey(record.ContentId);
        }

        /// <summary>Records that a remote replica just accepted the current revision of a record.</summary>
        /// <param name="record">The replicated record.</param>
        internal void RecordAnnouncement(DHTRecord record)
        {
            lock (_context.Gate)
            {
                _announced[record.Key.ToString()] = (record.Revision, Stopwatch.GetTimestamp());
            }
        }

        /// <summary>Forgets every local tree of a file and this node's provider claim for it.</summary>
        /// <param name="fileHash">The SHA-256 digest of the complete file.</param>
        /// <returns>Whether a tree or claim was held.</returns>
        internal bool RemoveLocalFile(string fileHash)
        {
            var removed = false;
            lock (_context.Gate)
            {
                var geometries = new List<string>();
                foreach (var entry in _contents)
                {
                    if (entry.Value.Record.FileHash == fileHash)
                    {
                        geometries.Add(entry.Key);
                    }
                }
                foreach (var geometry in geometries)
                {
                    removed |= RemoveLocalContentLocked(geometry);
                }
                if (_providers.TryGetValue(fileHash, out var providers))
                {
                    removed |= providers.Remove(_context.NodeId);
                }
            }
            return removed;
        }

        /// <summary>Checks whether the exact signed content geometry is registered locally.</summary>
        /// <param name="record">The signed content geometry.</param>
        /// <returns>Whether blocks of this geometry can be served from the local store.</returns>
        internal bool IsContentRegistered(DHTRecord record)
        {
            lock (_context.Gate)
            {
                return _contents.TryGetValue(record.ContentId, out var found) && found.Record.SameContent(record);
            }
        }

        /// <summary>Validates a new locally signed key revision before reading its content.</summary>
        /// <param name="name">The publisher-scoped name.</param>
        /// <param name="revision">The requested positive revision.</param>
        /// <exception cref="ArgumentException">The revision is nonpositive or does not advance the known revision.</exception>
        internal void ValidateRevision(string name, long revision)
        {
            var key = new DHTKey(_context.NodeId, name);
            lock (_context.Gate)
            {
                if (revision <= 0 || (_revisions.TryGetValue(key.ToString(), out var observed) && observed.Record.Revision >= revision))
                {
                    throw new ArgumentException("A publication revision must advance the locally observed key revision.", nameof(revision));
                }
            }
        }

        /// <summary>Registers verified local content and its signed key within metadata quotas.</summary>
        /// <param name="record">The signed content geometry.</param>
        /// <param name="tree">The verified tree of all content leaves.</param>
        /// <exception cref="IOException">The metadata quota is exhausted.</exception>
        /// <exception cref="InvalidDataException">The tree differs from the signed manifest.</exception>
        internal void RegisterContent(DHTRecord record, MerkleTree tree)
        {
            if (tree.Root != record.MerkleRoot || tree.Count != record.BlockCount)
            {
                throw new InvalidDataException("The complete Merkle tree differs from the signed manifest.");
            }
            lock (_context.Gate)
            {
                PruneIfDueLocked();
                var id = record.ContentId;
                if (CountOtherLeavesLocked(id) + tree.Count > _context.Options.MaxLocalLeaves)
                {
                    // Trees of expired records count until they are pruned; refuse only when live trees fill the quota.
                    PruneLocked();
                    if (CountOtherLeavesLocked(id) + tree.Count > _context.Options.MaxLocalLeaves)
                    {
                        throw new IOException("The local Merkle metadata quota is full.");
                    }
                }
                CacheRecord(record, (_context.Options.Capabilities & DHTCapabilities.Provide) == 0 ? null : new DHTPeer(_contact.CurrentLocked, Array.Empty<DHTEndpoint>()));
                SetLocalContentLocked(id, new LocalContent(record, tree));
            }
        }

        /// <summary>
        /// Caches a signed binding and an optional authenticated provider claim within fixed quotas, keeping at most
        /// <see cref="MaxProvidersPerNetwork"/> claims per globally routed network for each file.
        /// </summary>
        /// <param name="record">The signed record.</param>
        /// <param name="provider">The authenticated announcing peer at the endpoints observed for it, or null for a lookup cache.</param>
        /// <param name="providerAddress">The observed source address of the announcement, or null for local claims.</param>
        /// <exception cref="IOException">The record quota is full.</exception>
        /// <exception cref="InvalidDataException">The record is expired, too large or conflicts with its revision.</exception>
        internal void CacheRecord(DHTRecord record, DHTPeer? provider, IPAddress? providerAddress = null)
        {
            if (record.IsExpired || record.Length > _context.Options.MaxFileSize)
            {
                throw new InvalidDataException("Publication is expired or exceeds the node's file limit.");
            }
            lock (_context.Gate)
            {
                PruneIfDueLocked();
                var key = record.Key.ToString();
                if (!IsCurrentRevision(record))
                {
                    throw new InvalidDataException("The publication is below the retained publisher revision.");
                }
                EnsureRecordRoomLocked(key);
                _records.TryGetValue(key, out var existing);
                _records[key] = Newer(existing, record);
                _revisions[key] = (record, DateTimeOffset.UtcNow.AddDays(7).AddMinutes(2));
                if (record.IsWithdrawn)
                {
                    // Drop provider claims and local content that no remaining publication references.
                    PruneLocked();
                    return;
                }
                if (provider == null || provider.IsExpired || (provider.Capabilities & DHTCapabilities.Provide) == 0)
                {
                    return;
                }
                if (!_providers.TryGetValue(record.FileHash, out var providers))
                {
                    if (_providers.Count >= _context.Options.MaxRecords)
                    {
                        return;
                    }
                    providers = new Dictionary<string, ProviderClaim>();
                    _providers[record.FileHash] = providers;
                }
                if (providers.TryGetValue(provider.NodeId, out var known))
                {
                    providers[provider.NodeId] = new ProviderClaim(MergeProvider(known.Peer, provider), providerAddress ?? known.Address);
                }
                else if (providers.Count < 16 && HasProviderRoom(providers, providerAddress))
                {
                    providers[provider.NodeId] = new ProviderClaim(provider, providerAddress);
                }
            }
        }

        /// <summary>Rejects rollback below the retained publisher revision, including after a newer lease expires.</summary>
        /// <param name="record">The signed candidate.</param>
        /// <returns>Whether the candidate has not been superseded.</returns>
        /// <exception cref="InvalidDataException">The publisher signed conflicting equal-revision content.</exception>
        internal bool IsCurrentRevision(DHTRecord record)
        {
            lock (_context.Gate)
            {
                if (_revisions.TryGetValue(record.Key.ToString(), out var observed))
                {
                    if (record.Revision < observed.Record.Revision)
                    {
                        return false;
                    }
                    Newer(observed.Record, record);
                }
            }
            return true;
        }

        /// <summary>Selects the highest authenticated revision and refuses equal-revision equivocation.</summary>
        /// <param name="current">The current record, if any.</param>
        /// <param name="candidate">The candidate record.</param>
        /// <returns>The selected record.</returns>
        /// <exception cref="InvalidDataException">One publisher signed conflicting content at the same revision.</exception>
        internal static DHTRecord Newer(DHTRecord? current, DHTRecord candidate)
        {
            if (current == null || candidate.Revision > current.Revision)
            {
                return candidate;
            }
            if (candidate.Revision == current.Revision)
            {
                if (!current.SameContent(candidate))
                {
                    throw new InvalidDataException("Publisher equivocation at the same key revision.");
                }
                if (candidate.ExpiresAt > current.ExpiresAt)
                {
                    return candidate;
                }
            }
            return current;
        }

        /// <summary>Returns a bounded snapshot of live locally indexed providers.</summary>
        /// <param name="fileHash">The whole-file identifier.</param>
        /// <returns>Live providers; this node lists itself with its current contact and no endpoints, which requesters fill in.</returns>
        internal List<DHTPeer> LocalProviders(string fileHash)
        {
            var result = new List<DHTPeer>();
            lock (_context.Gate)
            {
                if (_providers.TryGetValue(fileHash, out var providers))
                {
                    foreach (var claim in providers.Values)
                    {
                        var peer = claim.Peer;
                        if (!peer.IsExpired && (peer.Capabilities & DHTCapabilities.Provide) != 0)
                        {
                            result.Add(peer.NodeId == _context.NodeId ? new DHTPeer(_contact.CurrentLocked, Array.Empty<DHTEndpoint>()) : peer);
                        }
                    }
                }
            }
            return result;
        }

        /// <summary>Checks whether a new provider claim from an address stays within the per-network limit.</summary>
        /// <param name="providers">The claims for one file.</param>
        /// <param name="address">The announcement's source address, or null for local claims.</param>
        /// <returns>Whether the claim may be added.</returns>
        internal static bool HasProviderRoom(Dictionary<string, ProviderClaim> providers, IPAddress? address)
        {
            if (address == null || !NetworkScope.IsDiversityLimited(address))
            {
                return true;
            }
            var count = 0;
            foreach (var claim in providers.Values)
            {
                if (claim.Address != null && NetworkScope.SameNetwork(claim.Address, address))
                {
                    count++;
                }
            }
            return count < MaxProvidersPerNetwork;
        }

        /// <summary>
        /// Lists the records a reannouncement covers, every locally available publication and this publisher's own
        /// withdrawals, each with the <see cref="Stopwatch"/> timestamp until which it yields to publications. A scheduled pass
        /// leaves out records that reached a replica under the same revision less than one
        /// <see cref="DHTNodeOptions.RepublishInterval"/> ago, so it neither repeats the announcements of a bulk publication
        /// nor renews claims long before they lapse, and a later pass includes them again. A listed record yields until its
        /// last accepted announcement, or the start of the pass if no replica accepted its revision, is
        /// <see cref="DHTNodeOptions.MaxRepublishInterval"/> old, which renews its provider claims before the shortest contact
        /// lease ends even during an endless publication. After a contact change nothing is left out and nothing yields.
        /// </summary>
        /// <param name="scheduled">Whether the list is for a scheduled maintenance pass rather than a contact change.</param>
        /// <returns>The records to reannounce with their deadlines, earliest deadline first.</returns>
        internal List<(DHTRecord Record, long Deadline)> LocalRecordsToReannounce(bool scheduled)
        {
            var now = Stopwatch.GetTimestamp();
            var maximumDeferral = StopwatchTicks(DHTNodeOptions.MaxRepublishInterval);
            var reannouncements = new List<(DHTRecord Record, long Deadline)>();
            lock (_context.Gate)
            {
                foreach (var entry in _records)
                {
                    if (!IsReannouncementDueLocked(entry.Key, entry.Value, scheduled, now))
                    {
                        continue;
                    }
                    var deadline = scheduled ? (LastAnnouncementLocked(entry.Key, entry.Value) ?? now) + maximumDeferral : now;
                    reannouncements.Add((entry.Value, deadline));
                }
            }
            reannouncements.Sort((first, second) => first.Deadline.CompareTo(second.Deadline));
            return reannouncements;
        }

        /// <summary>
        /// Gets the record to announce for a listed reannouncement once it stopped yielding to publications, or null when the
        /// wait made it unnecessary: the record expired, was superseded or is no longer served, or, in a scheduled pass, a
        /// publication or renewal announced it meanwhile.
        /// </summary>
        /// <param name="listed">The record as <see cref="LocalRecordsToReannounce"/> listed it.</param>
        /// <param name="scheduled">Whether the reannouncement belongs to a scheduled maintenance pass.</param>
        /// <returns>The current record of the key at the listed revision, or null.</returns>
        internal DHTRecord? PendingReannouncement(DHTRecord listed, bool scheduled)
        {
            var key = listed.Key.ToString();
            lock (_context.Gate)
            {
                if (!_records.TryGetValue(key, out var current) || current.Revision != listed.Revision || current.IsExpired
                    || !IsReannouncementDueLocked(key, current, scheduled, Stopwatch.GetTimestamp()))
                {
                    return null;
                }
                return current;
            }
        }

        /// <summary>Removes expired records, provider claims and unreferenced local tree metadata under the index lock.</summary>
        internal void PruneLocked()
        {
            _lastPrune = Stopwatch.GetTimestamp();
            var expired = new List<string>();
            foreach (var observed in _revisions)
            {
                if (observed.Value.RetainUntil <= DateTimeOffset.UtcNow)
                {
                    expired.Add(observed.Key);
                }
            }
            foreach (var key in expired)
            {
                _revisions.Remove(key);
            }
            expired.Clear();
            var referenced = new HashSet<string>();
            var geometries = new HashSet<string>();
            foreach (var entry in _records)
            {
                if (entry.Value.IsExpired)
                {
                    expired.Add(entry.Key);
                }
                else if (!entry.Value.IsWithdrawn)
                {
                    referenced.Add(entry.Value.FileHash);
                    geometries.Add(entry.Value.ContentId);
                }
            }
            foreach (var key in expired)
            {
                _records.Remove(key);
                _announced.Remove(key);
            }
            expired.Clear();
            foreach (var entry in _providers)
            {
                var peers = new List<string>();
                foreach (var peer in entry.Value)
                {
                    if (peer.Value.Peer.IsExpired)
                    {
                        peers.Add(peer.Key);
                    }
                }
                foreach (var peer in peers)
                {
                    entry.Value.Remove(peer);
                }
                if (entry.Value.Count == 0 || !referenced.Contains(entry.Key))
                {
                    expired.Add(entry.Key);
                }
            }
            foreach (var hash in expired)
            {
                _providers.Remove(hash);
            }
            expired.Clear();
            foreach (var entry in _contents)
            {
                if (!geometries.Contains(entry.Key))
                {
                    expired.Add(entry.Key);
                }
            }
            foreach (var key in expired)
            {
                RemoveLocalContentLocked(key);
            }
        }

        /// <summary>Counts the Merkle leaves of every registered tree except the geometry about to be registered or replaced.</summary>
        /// <param name="id">The geometry identifier being registered.</param>
        /// <returns>The leaves held by the other local trees.</returns>
        /// <remarks>The caller must hold the index lock.</remarks>
        private long CountOtherLeavesLocked(string id)
        {
            return _contents.TryGetValue(id, out var existing) ? _localLeaves - existing.Tree.Count : _localLeaves;
        }

        /// <summary>Registers or replaces the local tree of a geometry and keeps the leaf total in step.</summary>
        /// <param name="id">The geometry identifier.</param>
        /// <param name="content">The verified local content.</param>
        /// <remarks>The caller must hold the index lock.</remarks>
        private void SetLocalContentLocked(string id, LocalContent content)
        {
            if (_contents.TryGetValue(id, out var replaced))
            {
                _localLeaves -= replaced.Tree.Count;
            }
            _contents[id] = content;
            _localLeaves += content.Tree.Count;
        }

        /// <summary>Forgets the local tree of a geometry and keeps the leaf total in step.</summary>
        /// <param name="id">The geometry identifier.</param>
        /// <returns>Whether a tree was registered for the geometry.</returns>
        /// <remarks>The caller must hold the index lock.</remarks>
        private bool RemoveLocalContentLocked(string id)
        {
            if (!_contents.TryGetValue(id, out var removed))
            {
                return false;
            }
            _contents.Remove(id);
            _localLeaves -= removed.Tree.Count;
            return true;
        }

        /// <summary>Combines a repeated announcement with the known claim: the newest contact and the union of observed endpoints.</summary>
        /// <param name="known">The provider as claimed so far.</param>
        /// <param name="announced">The provider as it announced now.</param>
        /// <returns>The combined provider.</returns>
        private static DHTPeer MergeProvider(DHTPeer known, DHTPeer announced)
        {
            var contact = announced.Sequence >= known.Sequence ? announced.Contact : known.Contact;
            IReadOnlyList<DHTEndpoint> endpoints = known.Endpoints;
            foreach (var endpoint in announced.Endpoints)
            {
                endpoints = DHTPeer.Merge(endpoints, endpoint);
            }
            return new DHTPeer(contact, endpoints);
        }

        /// <summary>
        /// Checks the revision and record quotas for caching a key. A quota that appears full is pruned first, so only live
        /// entries can fill it, while the common case stays free of the full walk.
        /// </summary>
        /// <param name="key">The canonical lookup key about to be cached.</param>
        /// <exception cref="IOException">The revision or record quota is full of unexpired entries.</exception>
        private void EnsureRecordRoomLocked(string key)
        {
            var revisionQuota = _context.Options.MaxRecords * 4;
            if ((!_revisions.ContainsKey(key) && _revisions.Count >= revisionQuota)
                || (!_records.ContainsKey(key) && _records.Count >= _context.Options.MaxRecords))
            {
                PruneLocked();
                if (!_revisions.ContainsKey(key) && _revisions.Count >= revisionQuota)
                {
                    throw new IOException("The retained revision quota is full.");
                }
                if (!_records.ContainsKey(key) && _records.Count >= _context.Options.MaxRecords)
                {
                    throw new IOException("The local DHT record quota is full.");
                }
            }
        }

        /// <summary>
        /// Prunes the index unless it was pruned less than <see cref="s_pruneInterval"/> ago, so the paths that cache or
        /// register one record pay for one full walk per interval instead of one per record.
        /// </summary>
        private void PruneIfDueLocked()
        {
            if (Stopwatch.GetTimestamp() - _lastPrune >= s_pruneInterval)
            {
                PruneLocked();
            }
        }

        /// <summary>
        /// Checks whether a record is one this node reannounces, a locally available publication or this publisher's own
        /// withdrawal, and, for a scheduled pass, whether its <see cref="DHTNodeOptions.RepublishInterval"/> has passed.
        /// </summary>
        /// <param name="key">The canonical lookup key.</param>
        /// <param name="record">The record held for the key.</param>
        /// <param name="scheduled">Whether a scheduled maintenance pass asks rather than a contact change.</param>
        /// <param name="now">The current <see cref="Stopwatch"/> timestamp.</param>
        /// <returns>Whether the record is due for reannouncement.</returns>
        /// <remarks>The caller must hold the index lock.</remarks>
        private bool IsReannouncementDueLocked(string key, DHTRecord record, bool scheduled, long now)
        {
            bool isAnnouncedHere;
            if (record.IsWithdrawn)
            {
                isAnnouncedHere = record.Key.PublisherId == _context.NodeId;
            }
            else
            {
                isAnnouncedHere = (_context.Options.Capabilities & DHTCapabilities.Provide) != 0 && _contents.ContainsKey(record.ContentId);
            }
            if (!isAnnouncedHere)
            {
                return false;
            }
            var announced = LastAnnouncementLocked(key, record);
            return !scheduled || announced == null || now - announced.Value >= StopwatchTicks(_context.Options.RepublishInterval);
        }

        /// <summary>Gets when a record last reached a remote replica under its current revision.</summary>
        /// <param name="key">The canonical lookup key.</param>
        /// <param name="record">The record held for the key.</param>
        /// <returns>The <see cref="Stopwatch"/> timestamp of the last accepted announcement, or null if no replica accepted this revision.</returns>
        /// <remarks>The caller must hold the index lock.</remarks>
        private long? LastAnnouncementLocked(string key, DHTRecord record)
        {
            if (_announced.TryGetValue(key, out var announced) && announced.Revision == record.Revision)
            {
                return announced.Timestamp;
            }
            return null;
        }

        /// <summary>Converts a duration into <see cref="Stopwatch"/> ticks.</summary>
        /// <param name="duration">The duration.</param>
        /// <returns>The number of <see cref="Stopwatch"/> ticks that make up the duration.</returns>
        private static long StopwatchTicks(TimeSpan duration)
        {
            return (long)(duration.TotalSeconds * Stopwatch.Frequency);
        }
    }
}
