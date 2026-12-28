#nullable enable

using System;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;
using static MajDHTNetwork.Tests.TestSupport;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks that a node can stop serving content at once.</summary>
    public sealed class StopProvidingTests
    {
        /// <summary>Stops serving content: blocks and bitfields are refused and the node no longer lists itself as a peer.</summary>
        /// <returns>Completion after the provider stopped serving.</returns>
        [Fact]
        public async Task StopProvidingRefusesBlocksAndPeerLookups()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            await using var provider = new MajDHTNode(Options(DHTTransport.Tcp));
            await using var client = new MajDHTNode(Options(DHTTransport.Tcp));
            await Task.WhenAll(provider.StartAsync(token), client.StartAsync(token));
            await client.JoinAsync(provider.LocalPeer, token);
            var content = Crypto.Random(3000);
            using var source = new MemoryStream(content);
            var manifest = await provider.PublishAsync(source, cancellationToken: token);
            Assert.True(BytesEqual(content, await client.ReadBlockAsync(manifest, provider.LocalPeer, 0, cancellationToken: token)));
            Assert.True(provider.StopProviding(manifest.InfoHash));
            Assert.False(provider.StopProviding(manifest.InfoHash));
            await Assert.ThrowsAnyAsync<IOException>(() => client.ReadBlockAsync(manifest, provider.LocalPeer, 0, cancellationToken: token));
            Assert.Null(await client.GetManifestAsync(manifest.InfoHash, token));
            // Other nodes keep the earlier announcement until it lapses; the provider itself must stop naming itself.
            await using var asker = new ScriptedPeer(IPAddress.Parse("127.0.0.6"));
            using var find = new Wire();
            FindMessage.WriteRequest(find, FindMode.Peers, manifest.InfoHash);
            var answer = await asker.SendAsync(provider.LocalPeer, Operation.Find, find.ToArray(), token);
            Assert.Equal(0, answer.Status);
            using var found = new Wire(answer.Result);
            Assert.Empty(FindMessage.ReadResponse(found).Peers);
            Assert.ThrowsAny<ArgumentException>(() => provider.StopProviding("not-a-hash"));
        }
    }
}
