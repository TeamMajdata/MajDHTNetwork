#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;
using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>Checks that every node assists hole punching and that nodes keep sessions with live assistants, using real sockets.</summary>
    public sealed class TraversalAssistanceTests
    {
        /// <summary>
        /// Reads from a provider without a known endpoint after both nodes merely joined through the same ordinary node, whose
        /// options leave NAT traversal at its default.
        /// </summary>
        /// <param name="transport">The only transport enabled on every node.</param>
        /// <returns>Completion after the verified block arrived over the punched path.</returns>
        [Theory]
        [InlineData(DHTTransport.Tcp)]
        [InlineData(DHTTransport.Udp)]
        public async Task OrdinaryNodesIntroduceTheNodesThatJoinedThroughThem(DHTTransport transport)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            await using var ordinary = new MajDHTNode(DefaultOptions(transport));
            await using var provider = new MajDHTNode(DefaultOptions(transport));
            await using var client = new MajDHTNode(DefaultOptions(transport));
            await Task.WhenAll(ordinary.StartAsync(token), provider.StartAsync(token), client.StartAsync(token));
            var content = Crypto.Random(4000);
            using var source = new MemoryStream(content);
            var record = await provider.PublishAsync("assisted", source, cancellationToken: token);
            await provider.JoinAsync(ordinary.LocalPeer, token);
            await client.JoinAsync(ordinary.LocalPeer, token);
            var hint = Assert.Single(provider.LocalContact.Hints);
            Assert.Equal(ordinary.NodeId, hint.NodeId);
            var hidden = new DHTPeer(provider.LocalContact, Array.Empty<DHTEndpoint>());
            var block = await client.ReadBlockAsync(record, hidden, 0, cancellationToken: token);
            Assert.Equal(content, block.ToArray());
        }

        /// <summary>Replaces a Traversal node that went offline by a routed node, and names the replacement in the local contact.</summary>
        /// <returns>Completion after the contact names both remaining nodes.</returns>
        [Fact]
        public async Task OfflineAssistantsAreReplacedByRoutedNodes()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var token = deadline.Token;
            var options = DefaultOptions(DHTTransport.Tcp);
            options.MaxTraversalNodes = 2;
            options.NatRegistrationLifetime = TimeSpan.FromSeconds(1);
            options.MaintenanceInterval = TimeSpan.FromSeconds(1);
            await using var node = new MajDHTNode(options);
            await using var leaving = new MajDHTNode(DefaultOptions(DHTTransport.Tcp));
            await using var staying = new MajDHTNode(DefaultOptions(DHTTransport.Tcp));
            await using var spare = new MajDHTNode(DefaultOptions(DHTTransport.Tcp));
            await Task.WhenAll(node.StartAsync(token), leaving.StartAsync(token), staying.StartAsync(token), spare.StartAsync(token));
            await node.JoinAsync(leaving.LocalPeer, token);
            await node.JoinAsync(staying.LocalPeer, token);
            // Both session slots are taken, so this node only enters the routing table.
            await node.JoinAsync(spare.LocalPeer, token);
            Assert.Equal(Names(leaving, staying), HintedNodes(node));
            await leaving.StopAsync();
            while (!HintedNodes(node).SetEquals(Names(staying, spare)))
            {
                await Task.Delay(50, token);
            }
        }

        /// <summary>Collects the identifiers of nodes.</summary>
        /// <param name="nodes">The nodes.</param>
        /// <returns>The identifiers.</returns>
        private static HashSet<string> Names(params MajDHTNode[] nodes)
        {
            return nodes.Select(node => node.NodeId).ToHashSet();
        }

        /// <summary>Collects the identifiers a node's current contact names as hints.</summary>
        /// <param name="node">The running node.</param>
        /// <returns>The hinted identifiers.</returns>
        private static HashSet<string> HintedNodes(MajDHTNode node)
        {
            return node.LocalContact.Hints.Select(hint => hint.NodeId).ToHashSet();
        }

        /// <summary>Creates loopback options that keep the default NAT traversal behavior but poll quickly.</summary>
        /// <param name="transport">The only transport to bind.</param>
        /// <returns>Independent node options.</returns>
        private static DHTNodeOptions DefaultOptions(DHTTransport transport)
        {
            return new DHTNodeOptions
            {
                ListenAddresses = new List<IPAddress> { IPAddress.Loopback },
                TcpPort = transport == DHTTransport.Tcp ? 0 : (int?)null,
                UdpPort = transport == DHTTransport.Udp ? 0 : (int?)null,
                PreferredTransport = transport,
                RequestTimeout = TimeSpan.FromSeconds(1),
                NatPollInterval = TimeSpan.FromMilliseconds(75)
            };
        }
    }
}
