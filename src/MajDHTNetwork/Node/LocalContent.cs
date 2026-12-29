using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>
    /// Content this node serves: its manifest, the Merkle tree that authenticates its blocks and the blocks held in the content
    /// store. Content that is still being downloaded gains blocks one by one and serves each of them at once.
    /// </summary>
    internal sealed class LocalContent
    {
        /// <summary>Protects the tree and the held blocks; never taken around storage or network work.</summary>
        private readonly object _gate = new object();
        /// <summary>The blocks believed to be in the content store. The tree has learned every one of them.</summary>
        private Bitfield _blocks;
        /// <summary>The authentication tree.</summary>
        private MerkleTree _tree;
        /// <summary>Learns about the peers that contact this node while it downloads the content, otherwise null.</summary>
        private ISwarmObserver? _observer;
        /// <summary>Whether this node stopped serving the content.</summary>
        private volatile bool _isWithdrawn;

        /// <summary>Gets the manifest.</summary>
        internal DHTManifest Manifest { get; }
        /// <summary>
        /// Gets or sets the <see cref="Stopwatch"/> timestamp at which a remote node last accepted an announcement of the
        /// content, or null if none did yet; guarded by the state lock.
        /// </summary>
        internal long? AnnouncedAt { get; set; }
        /// <summary>Gets or sets whether a download of the content is running; guarded by the state lock.</summary>
        internal bool IsDownloading { get; set; }
        /// <summary>
        /// Gets or sets whether the content exists only through a running download, so that it disappears if that download
        /// fails; guarded by the state lock.
        /// </summary>
        internal bool IsPartial { get; set; }
        /// <summary>
        /// Gets whether this node stopped serving the content for good. A download of it may still be running, but no longer
        /// takes part in the swarm.
        /// </summary>
        internal bool IsWithdrawn => _isWithdrawn;

        /// <summary>Creates content all of whose blocks are held.</summary>
        /// <param name="manifest">The manifest.</param>
        /// <param name="tree">The complete tree, whose root the manifest names.</param>
        internal LocalContent(DHTManifest manifest, MerkleTree tree)
        {
            Manifest = manifest;
            _tree = tree;
            _blocks = Bitfield.Full(manifest.BlockCount);
        }

        /// <summary>Creates content of which no block is held yet.</summary>
        /// <param name="manifest">The manifest.</param>
        internal LocalContent(DHTManifest manifest)
        {
            Manifest = manifest;
            _tree = new MerkleTree(manifest);
            _blocks = new Bitfield(manifest.BlockCount);
        }

        /// <summary>Marks every block as held, for example after the content was published while it was being downloaded.</summary>
        /// <param name="tree">The complete tree, whose root the manifest names.</param>
        internal void Complete(MerkleTree tree)
        {
            lock (_gate)
            {
                _tree = tree;
                _blocks = Bitfield.Full(Manifest.BlockCount);
            }
        }

        /// <summary>Authenticates a downloaded block and learns its proof; the block is served only after <see cref="MarkHeld"/>.</summary>
        /// <param name="index">The block index.</param>
        /// <param name="block">The raw block.</param>
        /// <param name="proof">The packed sibling digests that came with the block.</param>
        /// <returns>The identifier under which to store the block.</returns>
        /// <exception cref="InvalidDataException">The block does not belong to the content.</exception>
        internal string Learn(int index, ReadOnlySpan<byte> block, ReadOnlySpan<byte> proof)
        {
            lock (_gate)
            {
                _tree.Add(Manifest, index, block, proof);
                return _tree.LeafId(index);
            }
        }

        /// <summary>Starts serving a block that <see cref="Learn"/> authenticated, once the content store holds it.</summary>
        /// <param name="index">The block index.</param>
        internal void MarkHeld(int index)
        {
            lock (_gate)
            {
                _blocks.Set(index, true);
            }
        }

        /// <summary>Stops serving a block that the content store no longer holds.</summary>
        /// <param name="index">The block index.</param>
        internal void MarkMissing(int index)
        {
            lock (_gate)
            {
                _blocks.Set(index, false);
            }
        }

        /// <summary>Copies the set of held blocks.</summary>
        /// <returns>An independent copy.</returns>
        internal Bitfield CopyHeld()
        {
            lock (_gate)
            {
                return _blocks.Clone();
            }
        }

        /// <summary>Exports what is needed to resume a download that wrote some blocks to its destination.</summary>
        /// <param name="written">The written blocks, all of which were held or learned.</param>
        /// <param name="endpoints">The endpoints of the peers that answered the download, the latest answer first.</param>
        /// <returns>The encoded <see cref="DownloadState"/>.</returns>
        internal byte[] ExportState(Bitfield written, IReadOnlyList<DHTEndpoint> endpoints)
        {
            lock (_gate)
            {
                return DownloadState.Encode(Manifest, written, _tree, endpoints);
            }
        }

        /// <summary>Records that this node stopped serving the content.</summary>
        internal void Withdraw()
        {
            _isWithdrawn = true;
        }

        /// <summary>Sets who learns about the peers of the swarm that contact this node.</summary>
        /// <param name="observer">The observer, or null when nobody needs to know any more.</param>
        internal void ReportPeers(ISwarmObserver? observer)
        {
            lock (_gate)
            {
                _observer = observer;
            }
        }

        /// <summary>Takes note that a peer asked for the blocks of the content.</summary>
        /// <param name="peer">The peer at the endpoint observed for it.</param>
        internal void Visited(DHTPeer peer)
        {
            FindObserver()?.PeerVisited(peer);
        }

        /// <summary>Takes note that a peer no longer serves the content.</summary>
        /// <param name="nodeId">The node identifier of the authenticated peer.</param>
        internal void Left(string nodeId)
        {
            FindObserver()?.PeerLeft(nodeId);
        }

        /// <summary>Gets the observer, which must be called without holding the lock.</summary>
        /// <returns>The observer, or null.</returns>
        private ISwarmObserver? FindObserver()
        {
            lock (_gate)
            {
                return _observer;
            }
        }

        /// <summary>Finds the storage identifier of a held block.</summary>
        /// <param name="index">The requested block index.</param>
        /// <returns>The identifier, or null when the block is not held.</returns>
        /// <exception cref="InvalidDataException">The index is outside the content.</exception>
        internal string? FindHeld(int index)
        {
            if (index < 0 || index >= Manifest.BlockCount)
            {
                throw new InvalidDataException("The requested block is outside the content.");
            }
            lock (_gate)
            {
                return _blocks.Has(index) ? _tree.LeafId(index) : null;
            }
        }

        /// <summary>Reauthenticates a stored block that was held.</summary>
        /// <param name="index">The block index.</param>
        /// <param name="block">The stored block.</param>
        /// <exception cref="InvalidDataException">The stored block was altered.</exception>
        internal void VerifyStored(int index, ReadOnlySpan<byte> block)
        {
            MerkleTree tree;
            lock (_gate)
            {
                tree = _tree;
            }
            // The leaf of a learned block never changes, so hashing the block needs no lock.
            tree.VerifyLocal(Manifest, index, block);
        }

        /// <summary>Writes the manifest, the held blocks and the news about other peers of the swarm as a Have result.</summary>
        /// <param name="response">The result encoder.</param>
        /// <param name="changes">What to tell about other peers.</param>
        internal void WriteHave(Wire response, SwarmChanges changes)
        {
            lock (_gate)
            {
                HaveMessage.WriteResponse(response, Manifest, _blocks, changes);
            }
        }

        /// <summary>Writes a held block and its authentication path as a Block result.</summary>
        /// <param name="response">The result encoder.</param>
        /// <param name="index">The block index.</param>
        /// <param name="block">The reauthenticated block.</param>
        internal void WriteBlock(Wire response, int index, ReadOnlySpan<byte> block)
        {
            lock (_gate)
            {
                BlockMessage.WriteResponse(response, block, _tree, index);
            }
        }
    }
}
