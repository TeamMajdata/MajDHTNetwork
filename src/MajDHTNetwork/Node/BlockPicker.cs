using System;
using System.Collections.Generic;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Chooses which block of one content to request next: the one that the fewest peers have, at random among equals, so that
    /// no block dies out with the peer that holds it. Once every missing block that some peer has is requested, a block may
    /// be requested from a second peer as well, so that one slow peer does not hold up the end of the download.
    /// </summary>
    /// <remarks>Instances are not synchronized.</remarks>
    internal sealed class BlockPicker
    {
        /// <summary>The most peers one block is requested from at the same time.</summary>
        internal const int MaxRequestsPerBlock = 2;
        /// <summary>The source of the random choice among equally rare blocks.</summary>
        private readonly Random _random = new Random();
        /// <summary>The blocks that are finished.</summary>
        private readonly Bitfield _finished;
        /// <summary>The blocks that are neither finished nor requested.</summary>
        private readonly Bitfield _idle;
        /// <summary>The number of known peers that have each block.</summary>
        private readonly int[] _availability;
        /// <summary>The idle blocks grouped by the number of peers that have them.</summary>
        private readonly List<List<int>> _groups = new List<List<int>>();
        /// <summary>The position of each idle block within its group.</summary>
        private readonly int[] _positions;
        /// <summary>The requests in flight, oldest first.</summary>
        private readonly List<(int Index, string NodeId)> _requests = new List<(int Index, string NodeId)>();

        /// <summary>Gets the number of blocks that are not finished.</summary>
        internal int MissingCount => _finished.Count - _finished.HeldCount;

        /// <summary>Creates a picker for the blocks that are still missing.</summary>
        /// <param name="finished">The blocks that need no download, which are copied.</param>
        internal BlockPicker(Bitfield finished)
        {
            _finished = finished.Clone();
            _idle = new Bitfield(finished.Count);
            _availability = new int[finished.Count];
            _positions = new int[finished.Count];
            _groups.Add(new List<int>(MissingCount));
            for (var index = 0; index < finished.Count; index++)
            {
                if (!finished.Has(index))
                {
                    AddIdle(index);
                }
            }
        }

        /// <summary>Takes note that a peer appeared, left, or has other blocks than before.</summary>
        /// <param name="before">The blocks counted for the peer so far, or null if none were.</param>
        /// <param name="after">The blocks to count for the peer from now on, or null for none.</param>
        internal void Recount(Bitfield? before, Bitfield? after)
        {
            for (var first = 0; first < _finished.Count; first += 8)
            {
                var old = before == null ? 0 : before.Bytes[first >> 3];
                var current = after == null ? 0 : after.Bytes[first >> 3];
                if (old == current)
                {
                    continue;
                }
                for (var offset = 0; offset < 8; offset++)
                {
                    var mask = 0x80 >> offset;
                    if (((old ^ current) & mask) != 0)
                    {
                        ChangeAvailability(first + offset, (current & mask) != 0 ? 1 : -1);
                    }
                }
            }
        }

        /// <summary>Chooses a block to request from a peer and counts the request as in flight.</summary>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <param name="blocks">The blocks counted for the peer.</param>
        /// <returns>The block index, or null when the peer has no block worth requesting now.</returns>
        internal int? Pick(string nodeId, Bitfield blocks)
        {
            int? picked;
            if (blocks.Overlaps(_idle))
            {
                picked = RarestIdle(blocks);
                RemoveIdle(picked.Value);
            }
            else
            {
                picked = OldestRepeatable(nodeId, blocks);
            }
            if (picked != null)
            {
                _requests.Add((picked.Value, nodeId));
            }
            return picked;
        }

        /// <summary>Ends a request without a block, which may be requested again if no other request for it is in flight.</summary>
        /// <param name="index">The block index.</param>
        /// <param name="nodeId">The peer's node identifier.</param>
        internal void Release(int index, string nodeId)
        {
            _requests.Remove((index, nodeId));
            if (!_finished.Has(index) && !_idle.Has(index) && CountRequests(index) == 0)
            {
                AddIdle(index);
            }
        }

        /// <summary>Ends a request that delivered its block.</summary>
        /// <param name="index">The block index.</param>
        /// <param name="nodeId">The peer's node identifier.</param>
        /// <returns>Whether the block was still missing; false for the slower one of two requests.</returns>
        internal bool Finish(int index, string nodeId)
        {
            _requests.Remove((index, nodeId));
            return _finished.Set(index, true);
        }

        /// <summary>Finds a rare idle block that a peer has.</summary>
        /// <param name="blocks">The peer's blocks, at least one of which is idle.</param>
        /// <returns>The block index.</returns>
        /// <exception cref="InvalidOperationException">The blocks were never counted.</exception>
        private int RarestIdle(Bitfield blocks)
        {
            foreach (var group in _groups)
            {
                var start = group.Count == 0 ? 0 : _random.Next(group.Count);
                for (var offset = 0; offset < group.Count; offset++)
                {
                    var index = group[(start + offset) % group.Count];
                    if (blocks.Has(index))
                    {
                        return index;
                    }
                }
            }
            throw new InvalidOperationException("An idle block is in no group.");
        }

        /// <summary>
        /// Finds the block that has been requested longest and may be requested from another peer too, once no idle block is
        /// left that any peer has.
        /// </summary>
        /// <param name="nodeId">The other peer's node identifier.</param>
        /// <param name="blocks">The other peer's blocks.</param>
        /// <returns>The block index, or null when there is none.</returns>
        private int? OldestRepeatable(string nodeId, Bitfield blocks)
        {
            if (_groups[0].Count != _idle.HeldCount)
            {
                return null;
            }
            foreach (var request in _requests)
            {
                var isUseful = !_finished.Has(request.Index) && blocks.Has(request.Index);
                if (isUseful && CountRequests(request.Index) < MaxRequestsPerBlock && !_requests.Contains((request.Index, nodeId)))
                {
                    return request.Index;
                }
            }
            return null;
        }

        /// <summary>Counts the requests in flight for a block.</summary>
        /// <param name="index">The block index.</param>
        /// <returns>The number of requests.</returns>
        private int CountRequests(int index)
        {
            var count = 0;
            foreach (var request in _requests)
            {
                if (request.Index == index)
                {
                    count++;
                }
            }
            return count;
        }

        /// <summary>Changes how many peers have a block.</summary>
        /// <param name="index">The block index.</param>
        /// <param name="change">One for a new holder, minus one for a lost one.</param>
        private void ChangeAvailability(int index, int change)
        {
            var isIdle = _idle.Has(index);
            if (isIdle)
            {
                RemoveIdle(index);
            }
            _availability[index] += change;
            if (isIdle)
            {
                AddIdle(index);
            }
        }

        /// <summary>Adds a block to the group of its availability.</summary>
        /// <param name="index">The block index.</param>
        private void AddIdle(int index)
        {
            while (_groups.Count <= _availability[index])
            {
                _groups.Add(new List<int>());
            }
            var group = _groups[_availability[index]];
            _positions[index] = group.Count;
            group.Add(index);
            _idle.Set(index, true);
        }

        /// <summary>Removes a block from its group, whose last block takes its position.</summary>
        /// <param name="index">The block index.</param>
        private void RemoveIdle(int index)
        {
            var group = _groups[_availability[index]];
            var last = group[group.Count - 1];
            group[_positions[index]] = last;
            _positions[last] = _positions[index];
            group.RemoveAt(group.Count - 1);
            _idle.Set(index, false);
        }
    }
}
