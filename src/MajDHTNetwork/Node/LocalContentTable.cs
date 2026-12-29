using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Holds the content this node serves and when each was last announced, within the Merkle leaf quota.</summary>
    internal sealed class LocalContentTable
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The served content by infohash.</summary>
        private readonly Dictionary<string, LocalContent> _contents = new Dictionary<string, LocalContent>(StringComparer.Ordinal);
        /// <summary>The Merkle leaves of all served content, kept in step with it so that registering does not walk every tree.</summary>
        private long _leaves;

        /// <summary>Creates an empty table.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        internal LocalContentTable(NodeContext context)
        {
            _context = context;
        }

        /// <summary>Finds served content.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <returns>The content, or null when this node does not serve it.</returns>
        internal LocalContent? Find(string infoHash)
        {
            lock (_context.Gate)
            {
                return _contents.TryGetValue(infoHash, out var content) ? content : null;
            }
        }

        /// <summary>Starts serving complete content; content that is already served is complete again afterwards.</summary>
        /// <param name="manifest">The manifest.</param>
        /// <param name="tree">The verified tree of all content leaves.</param>
        /// <exception cref="IOException">The Merkle leaf quota is exhausted.</exception>
        /// <exception cref="InvalidDataException">The tree differs from the manifest.</exception>
        internal void Register(DHTManifest manifest, MerkleTree tree)
        {
            if (tree.Root != manifest.MerkleRoot || tree.Count != manifest.BlockCount)
            {
                throw new InvalidDataException("The complete Merkle tree differs from the manifest.");
            }
            lock (_context.Gate)
            {
                if (_contents.TryGetValue(manifest.InfoHash, out var existing))
                {
                    existing.Complete(tree);
                    existing.IsPartial = false;
                    return;
                }
                AddLocked(new LocalContent(manifest, tree));
            }
        }

        /// <summary>
        /// Starts a download: content that is not served yet is served from now on with the blocks downloaded so far, and
        /// content that is already served keeps its blocks.
        /// </summary>
        /// <param name="manifest">The manifest.</param>
        /// <returns>The content, which the caller hands back to <see cref="EndDownload"/>.</returns>
        /// <exception cref="InvalidOperationException">The content is already being downloaded.</exception>
        /// <exception cref="IOException">The Merkle leaf quota is exhausted.</exception>
        internal LocalContent StartDownload(DHTManifest manifest)
        {
            lock (_context.Gate)
            {
                if (!_contents.TryGetValue(manifest.InfoHash, out var content))
                {
                    content = new LocalContent(manifest) { IsPartial = true };
                    AddLocked(content);
                }
                else if (content.IsDownloading)
                {
                    throw new InvalidOperationException("The content is already being downloaded.");
                }
                content.IsDownloading = true;
                return content;
            }
        }

        /// <summary>Ends a download; content that only existed through a failed download is no longer served.</summary>
        /// <param name="content">The content returned by <see cref="StartDownload"/>.</param>
        /// <param name="succeeded">Whether every block was downloaded.</param>
        internal void EndDownload(LocalContent content, bool succeeded)
        {
            lock (_context.Gate)
            {
                content.IsDownloading = false;
                // The caller may have stopped providing the content meanwhile, and something else may have taken its place.
                var isServed = _contents.TryGetValue(content.Manifest.InfoHash, out var current) && ReferenceEquals(current, content);
                if (!succeeded && content.IsPartial && isServed)
                {
                    RemoveLocked(content);
                }
                content.IsPartial = false;
            }
        }

        /// <summary>Stops serving content.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <returns>Whether the content was served.</returns>
        internal bool Remove(string infoHash)
        {
            lock (_context.Gate)
            {
                if (!_contents.TryGetValue(infoHash, out var content))
                {
                    return false;
                }
                RemoveLocked(content);
                return true;
            }
        }

        /// <summary>Stops serving all content.</summary>
        /// <returns>The infohashes of the content that was served.</returns>
        internal List<string> RemoveAll()
        {
            lock (_context.Gate)
            {
                var infoHashes = new List<string>(_contents.Keys);
                foreach (var infoHash in infoHashes)
                {
                    RemoveLocked(_contents[infoHash]);
                }
                return infoHashes;
            }
        }

        /// <summary>Adds content within the leaf quota.</summary>
        /// <param name="content">The content, which must not be served yet.</param>
        /// <exception cref="IOException">The Merkle leaf quota is exhausted.</exception>
        /// <remarks>The caller must hold the state lock.</remarks>
        private void AddLocked(LocalContent content)
        {
            if (_leaves + content.Manifest.BlockCount > _context.Options.MaxLocalLeaves)
            {
                throw new IOException("The local Merkle metadata quota is full.");
            }
            _contents.Add(content.Manifest.InfoHash, content);
            _leaves += content.Manifest.BlockCount;
        }

        /// <summary>Removes served content and returns its leaves to the quota.</summary>
        /// <param name="content">The content, which must be served.</param>
        /// <remarks>The caller must hold the state lock.</remarks>
        private void RemoveLocked(LocalContent content)
        {
            _contents.Remove(content.Manifest.InfoHash);
            _leaves -= content.Manifest.BlockCount;
            content.Withdraw();
        }

        /// <summary>Records that a remote node just accepted an announcement.</summary>
        /// <param name="infoHash">The announced infohash.</param>
        internal void MarkAnnounced(string infoHash)
        {
            lock (_context.Gate)
            {
                if (_contents.TryGetValue(infoHash, out var content))
                {
                    content.AnnouncedAt = Stopwatch.GetTimestamp();
                }
            }
        }

        /// <summary>
        /// Lists the content a reannouncement covers, each with the <see cref="Stopwatch"/> timestamp until which it yields to
        /// publications. A scheduled pass leaves out content announced less than one
        /// <see cref="DHTNodeOptions.RepublishInterval"/> ago, so it does not repeat the announcements of a bulk publication.
        /// Listed content yields until its last accepted announcement, or the start of the pass if there was none, is
        /// <see cref="DHTNodeOptions.MaxRepublishInterval"/> old, which renews the claims before they lapse even during an
        /// endless publication. After a contact change nothing is left out and nothing yields.
        /// </summary>
        /// <param name="scheduled">Whether the list is for a scheduled maintenance pass rather than a contact change.</param>
        /// <returns>The infohashes to reannounce with their deadlines, earliest deadline first.</returns>
        internal List<(string InfoHash, long Deadline)> ContentToReannounce(bool scheduled)
        {
            var now = Stopwatch.GetTimestamp();
            var maximumDeferral = StopwatchTicks(DHTNodeOptions.MaxRepublishInterval);
            var reannouncements = new List<(string InfoHash, long Deadline)>();
            lock (_context.Gate)
            {
                foreach (var entry in _contents)
                {
                    if (IsReannouncementDue(entry.Value, scheduled, now))
                    {
                        reannouncements.Add((entry.Key, scheduled ? (entry.Value.AnnouncedAt ?? now) + maximumDeferral : now));
                    }
                }
            }
            reannouncements.Sort((first, second) => first.Deadline.CompareTo(second.Deadline));
            return reannouncements;
        }

        /// <summary>
        /// Checks whether a listed reannouncement is still needed once it stopped yielding to publications: the content may no
        /// longer be served, or, in a scheduled pass, may have been announced meanwhile.
        /// </summary>
        /// <param name="infoHash">The infohash as <see cref="ContentToReannounce"/> listed it.</param>
        /// <param name="scheduled">Whether the reannouncement belongs to a scheduled maintenance pass.</param>
        /// <returns>Whether to announce the content.</returns>
        internal bool NeedsReannouncement(string infoHash, bool scheduled)
        {
            lock (_context.Gate)
            {
                return _contents.TryGetValue(infoHash, out var content) && IsReannouncementDue(content, scheduled, Stopwatch.GetTimestamp());
            }
        }

        /// <summary>Checks whether content is due in a reannouncement pass.</summary>
        /// <param name="content">The served content.</param>
        /// <param name="scheduled">Whether a scheduled maintenance pass asks rather than a contact change.</param>
        /// <param name="now">The current <see cref="Stopwatch"/> timestamp.</param>
        /// <returns>Whether the content is due.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        private bool IsReannouncementDue(LocalContent content, bool scheduled, long now)
        {
            return !scheduled || content.AnnouncedAt == null
                || now - content.AnnouncedAt.Value >= StopwatchTicks(_context.Options.RepublishInterval);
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
