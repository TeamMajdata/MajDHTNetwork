#nullable enable

using System;
using System.IO;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks how downloads, publications and the leaf quota share the table of served content.</summary>
    public sealed class LocalContentTableTests
    {
        /// <summary>Serves content from the start of its download and forgets it, with its leaves, when the download fails.</summary>
        [Fact]
        public void FailedDownloadsDisappear()
        {
            var table = Create(maxLeaves: 3);
            var manifest = Describe(Crypto.Random(3000), 1024).Manifest;
            var content = table.StartDownload(manifest);
            Assert.Same(content, table.Find(manifest.InfoHash));
            Assert.ThrowsAny<InvalidOperationException>(() => table.StartDownload(manifest));
            Assert.ThrowsAny<IOException>(() => table.StartDownload(Describe(Crypto.Random(1), 1024).Manifest));
            table.EndDownload(content, succeeded: false);
            Assert.Null(table.Find(manifest.InfoHash));
            var again = table.StartDownload(manifest);
            Assert.NotSame(content, again);
            table.EndDownload(again, succeeded: true);
            Assert.Same(again, table.Find(manifest.InfoHash));
        }

        /// <summary>Keeps content that was already served, or was published meanwhile, although its download fails.</summary>
        [Fact]
        public void PublishedContentOutlivesFailedDownloads()
        {
            var table = Create(maxLeaves: 8);
            var (served, servedTree) = Describe(Crypto.Random(3000), 1024);
            table.Register(served, servedTree);
            table.EndDownload(table.StartDownload(served), succeeded: false);
            Assert.NotNull(table.Find(served.InfoHash));
            var (published, publishedTree) = Describe(Crypto.Random(2000), 1024);
            var download = table.StartDownload(published);
            Assert.Null(download.FindHeld(1));
            table.Register(published, publishedTree);
            Assert.Equal(publishedTree.LeafId(1), download.FindHeld(1));
            table.EndDownload(download, succeeded: false);
            Assert.Same(download, table.Find(published.InfoHash));
        }

        /// <summary>Lets a caller stop providing content during its download without the ending download touching a newer entry.</summary>
        [Fact]
        public void StoppedDownloadsDoNotRemoveNewerContent()
        {
            var table = Create(maxLeaves: 3);
            var manifest = Describe(Crypto.Random(3000), 1024).Manifest;
            var stopped = table.StartDownload(manifest);
            Assert.True(table.Remove(manifest.InfoHash));
            var newer = table.StartDownload(manifest);
            table.EndDownload(stopped, succeeded: false);
            Assert.Same(newer, table.Find(manifest.InfoHash));
        }

        /// <summary>Stops serving everything at once, and tells running downloads that they no longer take part in their swarm.</summary>
        [Fact]
        public void EverythingCanBeWithdrawn()
        {
            var table = Create(maxLeaves: 5);
            var (served, servedTree) = Describe(Crypto.Random(2000), 1024);
            table.Register(served, servedTree);
            var download = table.StartDownload(Describe(Crypto.Random(3000), 1024).Manifest);
            Assert.False(download.IsWithdrawn);
            var withdrawn = table.RemoveAll();
            Assert.Equal(2, withdrawn.Count);
            Assert.Contains(served.InfoHash, withdrawn);
            Assert.Contains(download.Manifest.InfoHash, withdrawn);
            Assert.True(download.IsWithdrawn);
            Assert.Null(table.Find(served.InfoHash));
            Assert.Empty(table.RemoveAll());
            table.EndDownload(download, succeeded: false);
            table.StartDownload(Describe(Crypto.Random(5000), 1024).Manifest);
        }

        /// <summary>Creates the table of a node that was never started.</summary>
        /// <param name="maxLeaves">The leaf quota.</param>
        /// <returns>The empty table.</returns>
        private static LocalContentTable Create(int maxLeaves)
        {
            return new LocalContentTable(new NodeContext(new DHTNodeOptions { MaxLocalLeaves = maxLeaves }.Snapshot(), new DHTIdentity()));
        }
    }
}
