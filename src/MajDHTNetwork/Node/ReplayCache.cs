using System;
using System.Collections.Generic;
using System.IO;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Coalesces repeated requests and retains their replies within a bounded, expiring cache.</summary>
    internal sealed class ReplayCache
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The bounded request replay cache, keyed without strings so every request can be matched allocation-free.</summary>
        private readonly Dictionary<ReplayKey, CachedReply> _replies = new Dictionary<ReplayKey, CachedReply>();

        /// <summary>Creates an empty cache.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        internal ReplayCache(NodeContext context)
        {
            _context = context;
        }

        /// <summary>Finds the replay entry of a request, or creates one and makes the caller responsible for producing its reply.</summary>
        /// <param name="packet">The authenticated request.</param>
        /// <param name="owner">Whether the caller created the entry and must complete it.</param>
        /// <returns>The shared replay entry.</returns>
        /// <exception cref="InvalidDataException">The request identifier was reused with different content.</exception>
        /// <exception cref="IOException">The replay cache holds only pending requests.</exception>
        internal CachedReply ClaimReply(Packet packet, out bool owner)
        {
            var key = new ReplayKey(packet.Sender.NodeHash, packet.RequestId.Span);
            var fingerprint = new RequestFingerprint(packet.Kind, packet.Body.Span);
            lock (_context.Gate)
            {
                if (_replies.TryGetValue(key, out var found))
                {
                    if (!found.Fingerprint.Equals(fingerprint))
                    {
                        throw new InvalidDataException("A request identifier was reused for different content.");
                    }
                    owner = false;
                    return found;
                }
                PruneRepliesLocked();
                var cached = new CachedReply(fingerprint);
                _replies.Add(key, cached);
                owner = true;
                return cached;
            }
        }

        /// <summary>Removes expired replay entries and, when the cache is full, the oldest completed entry.</summary>
        /// <exception cref="IOException">The cache is full of pending requests.</exception>
        /// <remarks>The caller must hold the state lock.</remarks>
        private void PruneRepliesLocked()
        {
            var expiry = DateTimeOffset.UtcNow.AddMinutes(-2);
            List<ReplayKey>? removals = null;
            foreach (var entry in _replies)
            {
                if (entry.Value.Completion.Task.IsCompleted && entry.Value.Created < expiry)
                {
                    removals ??= new List<ReplayKey>();
                    removals.Add(entry.Key);
                }
            }
            if (removals != null)
            {
                foreach (var key in removals)
                {
                    _replies.Remove(key);
                }
            }
            if (_replies.Count < _context.Options.MaxConcurrentRequests * 4)
            {
                return;
            }
            var found = false;
            var oldest = default(ReplayKey);
            var time = DateTimeOffset.MaxValue;
            foreach (var entry in _replies)
            {
                if (entry.Value.Completion.Task.IsCompleted && entry.Value.Created < time)
                {
                    found = true;
                    oldest = entry.Key;
                    time = entry.Value.Created;
                }
            }
            if (!found)
            {
                throw new IOException("Request replay cache is busy.");
            }
            _replies.Remove(oldest);
        }
    }
}
