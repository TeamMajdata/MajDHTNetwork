#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>
    /// Exercises reverse connections, by which a provider behind an endpoint-dependent mapping dials a public downloader, and
    /// the ticket, identity, address and confirmation checks that protect them.
    /// </summary>
    [Trait("Category", "NAT")]
    public sealed class ReverseConnectionTests
    {
        /// <summary>
        /// Downloads from a provider whose NAT mapping differs per destination: the Traversal node observes a port where nothing
        /// answers, so only the provider's own connection to the public downloader can carry the blocks.
        /// </summary>
        /// <param name="transport">The only transport enabled on every node.</param>
        /// <returns>Completion after every block arrived, also after the Traversal nodes stopped.</returns>
        [Theory]
        [InlineData(DHTTransport.Tcp)]
        [InlineData(DHTTransport.Udp)]
        public async Task PublicDownloadersReadFromProvidersBehindEndpointDependentMappings(DHTTransport transport)
        {
            Assert.SkipUnless(Socket.OSSupportsIPv6, "The host does not support IPv6 sockets.");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var token = deadline.Token;
            await using var provider = new MajDHTNode(ProviderOptions(transport));
            await using var client = new MajDHTNode(Options(transport, DHTCapabilities.Download, true));
            await Task.WhenAll(provider.StartAsync(token), client.StartAsync(token));
            var content = Crypto.Random(40001);
            using var source = new MemoryStream(content);
            var record = await provider.PublishAsync("reverse/provider", source, cancellationToken: token);
            DHTPeer hidden;
            using var file = new MemoryStream();
            await using (await SymmetricNatObservers.StartAsync(provider, transport, token))
            {
                Assert.True(provider.LocalContact.HasEndpointDependentMapping);
                hidden = new DHTPeer(provider.LocalContact, Array.Empty<DHTEndpoint>());
                file.Write((await client.ReadBlockAsync(record, hidden, 0, cancellationToken: token)).Span);
            }
            for (var index = 1; index < record.BlockCount; index++)
            {
                file.Write((await client.ReadBlockAsync(record, hidden, index, cancellationToken: token)).Span);
            }
            Assert.True(TestSupport.BytesEqual(content, file.ToArray()), "The reverse connection must deliver the verified file.");
        }

        /// <summary>Opens no path when the downloader is not public, even if the provider's probe happens to arrive.</summary>
        /// <param name="transport">The only transport enabled on every node.</param>
        /// <returns>Completion after the explicit punch and the block read failed.</returns>
        [Theory]
        [InlineData(DHTTransport.Tcp)]
        [InlineData(DHTTransport.Udp)]
        public async Task DownloadersThatAreNotPublicRejectReverseConnections(DHTTransport transport)
        {
            Assert.SkipUnless(Socket.OSSupportsIPv6, "The host does not support IPv6 sockets.");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var token = deadline.Token;
            await using var provider = new MajDHTNode(ProviderOptions(transport));
            await using var client = new MajDHTNode(Options(transport, DHTCapabilities.Download, false));
            await Task.WhenAll(provider.StartAsync(token), client.StartAsync(token));
            using var source = new MemoryStream(Crypto.Random(2000));
            var record = await provider.PublishAsync("reverse/unknown", source, cancellationToken: token);
            await using var observers = await SymmetricNatObservers.StartAsync(provider, transport, token);
            var hidden = new DHTPeer(provider.LocalContact, Array.Empty<DHTEndpoint>());
            Assert.False(await client.TryPunchAsync(hidden, observers.Introducer, transport, token));
            await Assert.ThrowsAnyAsync<IOException>(() => client.ReadBlockAsync(record, hidden, 0, cancellationToken: token));
        }

        /// <summary>
        /// Rejects probes from another port that carry a forged ticket, come from another identity or lack the signed claim of an
        /// endpoint-dependent mapping, and accepts the introduced identity with the valid ticket.
        /// </summary>
        /// <param name="transport">The only enabled transport.</param>
        /// <returns>Completion after the rejections and the block read over the confirmed reverse connection.</returns>
        [Theory]
        [InlineData(DHTTransport.Tcp)]
        [InlineData(DHTTransport.Udp)]
        public async Task ReverseProbesStayBoundToTicketIdentityAndSignedMapping(DHTTransport transport)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var token = deadline.Token;
            await using var traversal = new MajDHTNode(Options(transport, DHTCapabilities.Traversal, false));
            await using var target = new MajDHTNode(Options(transport, DHTCapabilities.Download, true));
            await using var introduced = new NATProtocolPeer(transport, endpointDependentMapping: true);
            await using var unclaimed = new NATProtocolPeer(transport, introduced.Identity, introduced.Content);
            await using var stranger = new NATProtocolPeer(transport, endpointDependentMapping: true);
            await using var reversed = new NATProtocolPeer(transport, introduced.Identity, introduced.Content, true) { AcceptsPunches = true };
            await Task.WhenAll(traversal.StartAsync(token), target.StartAsync(token));
            var ticket = await IntroduceAsync(introduced, traversal, target, token);
            var forged = (byte[])ticket.Clone();
            forged[0] ^= 1;
            Assert.Equal(1, await PunchAsync(reversed, target, forged, token));
            Assert.Equal(1, await PunchAsync(stranger, target, ticket, token));
            Assert.Equal(1, await PunchAsync(unclaimed, target, ticket, token));
            Assert.False(reversed.PunchObserved.Task.IsCompleted, "A rejected probe must not attract traffic.");
            Assert.False(stranger.PunchObserved.Task.IsCompleted, "A rejected probe must not attract traffic.");
            Assert.False(unclaimed.PunchObserved.Task.IsCompleted, "A rejected probe must not attract traffic.");

            Assert.Equal(0, await PunchAsync(reversed, target, ticket, token));
            await reversed.PunchObserved.Task.WaitAsync(token);
            await traversal.StopAsync();
            var hidden = new DHTPeer(introduced.Peer.Contact, Array.Empty<DHTEndpoint>());
            var block = await ReadOnceConfirmedAsync(target, introduced.Record, hidden, token);
            Assert.Equal(introduced.Content, block.ToArray());
        }

        /// <summary>Records no route to the source of a valid probe until the introduced identity accepts a probe there.</summary>
        /// <param name="transport">The only enabled transport.</param>
        /// <returns>Completion after the declined confirmation left the provider unreachable.</returns>
        [Theory]
        [InlineData(DHTTransport.Tcp)]
        [InlineData(DHTTransport.Udp)]
        public async Task UnconfirmedReverseConnectionsCannotCaptureRoutes(DHTTransport transport)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var token = deadline.Token;
            await using var traversal = new MajDHTNode(Options(transport, DHTCapabilities.Traversal, false));
            await using var target = new MajDHTNode(Options(transport, DHTCapabilities.Download, true));
            await using var introduced = new NATProtocolPeer(transport, endpointDependentMapping: true);
            await using var declining = new NATProtocolPeer(transport, introduced.Identity, introduced.Content, true);
            await Task.WhenAll(traversal.StartAsync(token), target.StartAsync(token));
            var ticket = await IntroduceAsync(introduced, traversal, target, token);
            Assert.Equal(0, await PunchAsync(declining, target, ticket, token));
            await declining.PunchObserved.Task.WaitAsync(token);
            await traversal.StopAsync();
            var hidden = new DHTPeer(introduced.Peer.Contact, Array.Empty<DHTEndpoint>());
            await Assert.ThrowsAnyAsync<IOException>(() => target.ReadBlockAsync(introduced.Record, hidden, 0, cancellationToken: token));
        }

        /// <summary>Tolerates only another port of the introduced address, and never records such a source without confirmation.</summary>
        /// <returns>Completion after the probe loop of the unbound transport drained.</returns>
        [Fact]
        public async Task ReverseProbesMustComeFromTheIntroducedAddressAndTransport()
        {
            var token = TestContext.Current.CancellationToken;
            var options = Options(DHTTransport.Udp, DHTCapabilities.Download, true).Snapshot();
            var context = new NodeContext(options, new DHTIdentity());
            await using var transport = new SocketTransport(options,
                (packet, cancellationToken) => Task.FromResult(ReadOnlyMemory<byte>.Empty), NullLogger.Instance);
            var contact = new LocalContactState(context, new AssistantSessionTable(context), () => { }, () => { });
            lock (context.Gate)
            {
                contact.RefreshLocalContactLocked();
            }
            context.MarkStarted();
            var statistics = new PeerStatisticsStore();
            var link = new PeerLink(context, transport, contact, new PeerExchange(context, transport, statistics), statistics);
            var routes = new DirectRouteTable(context);
            var punches = new PunchSessions(link, new HostedRegistry(context), routes);
            var peer = DHTContact.Create(new DHTIdentity(), DHTCapabilities.Provide, DHTReachability.Unknown, true, Array.Empty<DHTPeer>(),
                TimeSpan.FromHours(1));
            var introduced = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 4000);
            var ticket = Crypto.Random(TraversalMessage.TicketLength);
            var session = punches.StartPunchSession(
                new PunchInvitation(peer, DHTTransport.Udp, introduced, ticket, DateTimeOffset.UtcNow.AddMinutes(1)), token);
            var probe = new Packet(peer, Crypto.Random(16), (byte)Operation.Punch, ticket);

            Assert.Throws<InvalidDataException>(() => punches.DispatchPunch(probe, DHTTransport.Udp, new IPEndPoint(IPAddress.Parse("192.0.2.2"), 4000)));
            Assert.Throws<InvalidDataException>(() => punches.DispatchPunch(probe, DHTTransport.Tcp, new IPEndPoint(introduced.Address, 4001)));
            punches.DispatchPunch(probe, DHTTransport.Udp, new IPEndPoint(introduced.Address, 4001));
            Assert.False(routes.HasDirectRoute(peer.NodeId, DHTTransport.Udp));
            punches.DispatchPunch(probe, DHTTransport.Udp, introduced);
            Assert.True(routes.HasDirectRoute(peer.NodeId, DHTTransport.Udp));

            context.Stop();
            await session.Work.WaitAsync(token);
        }

        /// <summary>Registers a protocol peer with a Traversal node, introduces it to a target and waits until the target probes it.</summary>
        /// <param name="introduced">The introduced peer.</param>
        /// <param name="traversal">The Traversal node.</param>
        /// <param name="target">The node that receives the introduction.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>The shared ticket.</returns>
        private static async Task<byte[]> IntroduceAsync(NATProtocolPeer introduced, MajDHTNode traversal, MajDHTNode target, CancellationToken token)
        {
            await target.RegisterTraversalAsync(traversal.LocalPeer, token);
            using var registration = new Wire();
            TraversalMessage.WriteRegisterRequest(registration);
            ResponseStatus.ReadResult(await introduced.ExchangeAsync(traversal.LocalPeer, Operation.Traversal, registration.WrittenMemory, token));
            using var request = new Wire();
            TraversalMessage.WriteIntroduceRequest(request, target.NodeId);
            var response = await introduced.ExchangeAsync(traversal.LocalPeer, Operation.Traversal, request.WrittenMemory, token);
            using var reader = new Wire(ResponseStatus.ReadResult(response));
            var ticket = TraversalMessage.ReadIntroduceResponse(reader).Ticket.ToArray();
            await introduced.PunchObserved.Task.WaitAsync(token);
            return ticket;
        }

        /// <summary>Sends one probe and reads its response status.</summary>
        /// <param name="sender">The probing peer.</param>
        /// <param name="target">The probed node.</param>
        /// <param name="ticket">The ticket to present.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>Zero when the probe was accepted, or one when it was rejected.</returns>
        private static async Task<byte> PunchAsync(NATProtocolPeer sender, MajDHTNode target, byte[] ticket, CancellationToken token)
        {
            using var reader = new Wire(await sender.ExchangeAsync(target.LocalPeer, Operation.Punch, ticket, token));
            return reader.Byte();
        }

        /// <summary>Reads the first block, retrying while the confirmation that records the route is still completing.</summary>
        /// <param name="reader">The reading node.</param>
        /// <param name="record">The signed manifest.</param>
        /// <param name="provider">The provider without a known endpoint.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>The verified block.</returns>
        /// <exception cref="OperationCanceledException">The deadline expired before the route was usable.</exception>
        private static async Task<ReadOnlyMemory<byte>> ReadOnceConfirmedAsync(MajDHTNode reader, DHTRecord record, DHTPeer provider,
            CancellationToken token)
        {
            while (true)
            {
                try
                {
                    return await reader.ReadBlockAsync(record, provider, 0, cancellationToken: token);
                }
                catch (IOException)
                {
                    await Task.Delay(50, token);
                }
            }
        }

        /// <summary>Creates fast loopback options.</summary>
        /// <param name="transport">The only transport to bind.</param>
        /// <param name="capabilities">The advertised services.</param>
        /// <param name="publiclyReachable">Whether the node advertises public reachability.</param>
        /// <returns>Independent node options.</returns>
        private static DHTNodeOptions Options(DHTTransport transport, DHTCapabilities capabilities, bool publiclyReachable)
        {
            return new DHTNodeOptions
            {
                ListenAddresses = new List<IPAddress> { IPAddress.Loopback },
                PubliclyReachable = publiclyReachable,
                TcpPort = transport == DHTTransport.Tcp ? 0 : (int?)null,
                UdpPort = transport == DHTTransport.Udp ? 0 : (int?)null,
                PreferredTransport = transport,
                Capabilities = capabilities,
                // As with the default options, one unanswered probe could use up the whole traversal budget.
                RequestTimeout = TimeSpan.FromSeconds(3),
                UdpAttempts = 2,
                NatTraversalTimeout = TimeSpan.FromSeconds(3),
                NatPollInterval = TimeSpan.FromMilliseconds(75),
                NatRegistrationLifetime = TimeSpan.FromSeconds(3)
            };
        }

        /// <summary>Creates the options of a provider that also listens on IPv6, over which its second observer is reached.</summary>
        /// <param name="transport">The only transport to bind.</param>
        /// <returns>Independent node options.</returns>
        private static DHTNodeOptions ProviderOptions(DHTTransport transport)
        {
            var options = Options(transport, DHTCapabilities.Download | DHTCapabilities.Provide, false);
            options.ListenAddresses = new List<IPAddress> { IPAddress.Loopback, IPAddress.IPv6Loopback };
            return options;
        }
    }
}
