using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Node
{
    /// <summary>Answers the lookup, announcement, departure, bitfield and block requests of peers.</summary>
    internal sealed class ContentService
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The signed local contact.</summary>
        private readonly LocalContactState _contact;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The peers this node knows for each infohash.</summary>
        private readonly SwarmRecords _swarms;
        /// <summary>The content this node serves.</summary>
        private readonly LocalContentTable _contents;
        /// <summary>The reader of locally stored blocks.</summary>
        private readonly LocalBlockReader _blocks;

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="link">The parts needed to exchange authenticated requests.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="swarms">The peers this node knows for each infohash.</param>
        /// <param name="contents">The content this node serves.</param>
        /// <param name="blocks">The reader of locally stored blocks.</param>
        internal ContentService(PeerLink link, PeerDirectory peers, SwarmRecords swarms, LocalContentTable contents, LocalBlockReader blocks)
        {
            _context = link.Context;
            _contact = link.Contact;
            _peers = peers;
            _swarms = swarms;
            _contents = contents;
            _blocks = blocks;
        }

        /// <summary>Answers a lookup with the nearest lookup hops and, on request, peers of the target's swarm.</summary>
        /// <param name="request">The operation arguments.</param>
        /// <param name="response">The encoder receiving the result.</param>
        /// <exception cref="InvalidDataException">The request is malformed.</exception>
        internal void DispatchFind(Wire request, Wire response)
        {
            var find = FindMessage.ReadRequest(request);
            IReadOnlyList<DHTPeer> peers = Array.Empty<DHTPeer>();
            if (find.Mode == FindMode.Peers)
            {
                peers = SwarmPeers(find.Target);
            }
            FindMessage.WriteResponse(response, _peers.RoutedPeers(find.Target, _context.Options.BucketSize), peers);
        }

        /// <summary>Lists the sender as a peer that serves an infohash, at the source this node observed.</summary>
        /// <param name="packet">The authenticated announcement.</param>
        /// <param name="request">The operation arguments.</param>
        /// <param name="transport">The receiving transport.</param>
        /// <param name="source">The socket source endpoint, at which the peer was observed.</param>
        /// <exception cref="IOException">The swarm index has no room for the sender.</exception>
        /// <exception cref="InvalidDataException">The request is malformed.</exception>
        internal void DispatchAnnounce(Packet packet, Wire request, DHTTransport transport, IPEndPoint source)
        {
            var infoHash = AnnounceMessage.ReadRequest(request);
            _swarms.Announced.Announce(infoHash, DHTPeer.Observed(packet.Sender, transport, source), source.Address);
        }

        /// <summary>Stops naming the sender as a peer of the given swarms, also to a running download of the content.</summary>
        /// <param name="packet">The authenticated request, which can only speak for its sender.</param>
        /// <param name="request">The operation arguments.</param>
        /// <exception cref="InvalidDataException">The request is malformed.</exception>
        internal void DispatchLeave(Packet packet, Wire request)
        {
            foreach (var infoHash in LeaveMessage.ReadRequest(request))
            {
                _swarms.Remove(infoHash, packet.Sender.NodeId);
                _contents.Find(infoHash)?.Left(packet.Sender.NodeId);
            }
        }

        /// <summary>
        /// Answers with the manifest of served content and the blocks this node holds so far. A sender that takes part in the
        /// swarm also learns about other peers, and they about it. A download of the content learns about every sender, which may
        /// have blocks itself.
        /// </summary>
        /// <param name="sender">The authenticated sender at the endpoint observed for it.</param>
        /// <param name="request">The operation arguments.</param>
        /// <param name="response">The encoder receiving the result.</param>
        /// <param name="cancellationToken">The handler lifetime.</param>
        /// <returns>Completion after the result was written.</returns>
        /// <exception cref="IOException">The content is not available.</exception>
        /// <exception cref="InvalidDataException">The request is malformed.</exception>
        internal async Task DispatchHaveAsync(DHTPeer sender, Wire request, Wire response, CancellationToken cancellationToken)
        {
            var have = HaveMessage.ReadRequest(request);
            var content = await _blocks.FindServedAsync(have.InfoHash, cancellationToken).ConfigureAwait(false);
            IReadOnlyList<DHTPeer> peers = Array.Empty<DHTPeer>();
            if (have.Mode == HaveMode.BlocksAndPeers)
            {
                peers = _swarms.Recent.Select(have.InfoHash, sender.NodeId);
                _swarms.Recent.Record(have.InfoHash, sender, sender.Endpoints[0].NetworkAddress);
            }
            content.WriteHave(response, peers);
            content.Visited(sender);
        }

        /// <summary>Serves one block of locally available content.</summary>
        /// <param name="request">The operation arguments.</param>
        /// <param name="response">The encoder receiving the block and its authentication path.</param>
        /// <param name="cancellationToken">The handler lifetime.</param>
        /// <returns>Completion after the block was written.</returns>
        /// <exception cref="IOException">The content is not available.</exception>
        /// <exception cref="InvalidDataException">The request is malformed or names a block outside the content.</exception>
        internal async Task DispatchBlockAsync(Wire request, Wire response, CancellationToken cancellationToken)
        {
            var block = BlockMessage.ReadRequest(request);
            var content = await _blocks.FindServedAsync(block.InfoHash, cancellationToken).ConfigureAwait(false);
            var bytes = await _blocks.ReadBlockAsync(content, block.Index, cancellationToken).ConfigureAwait(false);
            content.WriteBlock(response, block.Index, bytes.Span);
        }

        /// <summary>Selects the peers to name for a swarm: this node if it serves the content, and random peers that announced it.</summary>
        /// <param name="infoHash">The infohash.</param>
        /// <returns>
        /// At most <see cref="PeerList.MaxPeers"/> peers. This node lists itself without endpoints, which requesters fill in.
        /// </returns>
        private List<DHTPeer> SwarmPeers(string infoHash)
        {
            var isServed = _contents.Find(infoHash) != null;
            var peers = _swarms.Announced.Peers(infoHash, isServed ? PeerList.MaxPeers - 1 : PeerList.MaxPeers);
            if (isServed)
            {
                peers.Insert(0, new DHTPeer(_contact.LocalContact, Array.Empty<DHTEndpoint>()));
            }
            return peers;
        }
    }
}
