using Microsoft.Extensions.Logging;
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
    /// <summary>Exports the routing table and restores it by asking the saved contacts for their current state.</summary>
    internal sealed class RoutingSnapshots
    {
        /// <summary>The options, identity, state lock and lifetime shared by the node.</summary>
        private readonly NodeContext _context;
        /// <summary>The routing table and the verification of inbound senders.</summary>
        private readonly PeerDirectory _peers;
        /// <summary>The bootstrap and iterative lookups.</summary>
        private readonly PeerDiscovery _discovery;
        /// <summary>The registrations with Traversal nodes.</summary>
        private readonly AssistantClient _assistants;
        /// <summary>The requests for contacts of which only an endpoint is known.</summary>
        private readonly HelloClient _hello;
        /// <summary>The maximum contacts in a routing snapshot: the largest possible routing table.</summary>
        private const int MaxSnapshotContacts = 4096;
        /// <summary>The maximum saved contacts contacted at once while a snapshot is restored.</summary>
        private const int MaxRestoreParallelism = 16;
        /// <summary>
        /// Gets how many saved contacts a restoration contacts at once: at most <see cref="MaxRestoreParallelism"/> and at most
        /// half of the outgoing exchange budget, which leaves room for a background bootstrap and lookups.
        /// </summary>
        private int RestoreParallelism => Math.Max(1, Math.Min(MaxRestoreParallelism, _context.Options.MaxConcurrentRequests / 2));

        /// <summary>Associates the component with the parts it uses.</summary>
        /// <param name="context">The options, identity, state lock and lifetime shared by the node.</param>
        /// <param name="peers">The routing table and the verification of inbound senders.</param>
        /// <param name="discovery">The bootstrap and iterative lookups.</param>
        /// <param name="assistants">The registrations with Traversal nodes.</param>
        /// <param name="hello">The requests for contacts of which only an endpoint is known.</param>
        internal RoutingSnapshots(NodeContext context, PeerDirectory peers, PeerDiscovery discovery, AssistantClient assistants, HelloClient hello)
        {
            _context = context;
            _peers = peers;
            _discovery = discovery;
            _assistants = assistants;
            _hello = hello;
        }

        /// <inheritdoc cref="MajDHTNode.ExportRoutingTable()" />
        internal byte[] ExportRoutingTable()
        {
            var contacts = new List<DHTPeer>();
            foreach (var peer in _peers.RoutedPeers(_context.NodeId, MaxSnapshotContacts))
            {
                if (peer.Endpoints.Count != 0)
                {
                    contacts.Add(peer);
                }
            }
            using var writer = new Wire();
            writer.Put(ProtocolTags.RoutingSnapshot);
            writer.PutLong(contacts.Count);
            foreach (var peer in contacts)
            {
                writer.PutText(peer.NodeId);
                peer.WriteEndpoints(writer);
            }
            return writer.ToArray();
        }

        /// <inheritdoc cref="MajDHTNode.RestoreRoutingTableAsync(ReadOnlyMemory{byte}, CancellationToken)" />
        internal async Task<int> RestoreRoutingTableAsync(ReadOnlyMemory<byte> snapshot, CancellationToken cancellationToken)
        {
            var contacts = ReadRoutingSnapshot(snapshot);
            using var cancellation = _context.OperationCancellation(cancellationToken);
            if (contacts.Count == 0)
            {
                _context.Log(LogLevel.Information, "The routing snapshot describes no contacts.");
                return 0;
            }
            var restored = 0;
            await BoundedParallel.ForEachAsync(contacts, RestoreParallelism, async contact =>
            {
                if (await RestoreContactAsync(contact, cancellation.Token).ConfigureAwait(false))
                {
                    Interlocked.Increment(ref restored);
                }
            }).ConfigureAwait(false);
            if (restored == 0)
            {
                _context.Log(LogLevel.Warning, "No saved routing contact answered under its saved identity.");
                return 0;
            }
            await _discovery.LookupAsync(FindMode.Nodes, _context.NodeId, cancellation.Token).ConfigureAwait(false);
            _context.Log(LogLevel.Information, "Routing table restored and neighbor discovery completed.");
            return restored;
        }

        /// <summary>Asks a saved contact's endpoints for its current signed contact until one answers under the saved identity.</summary>
        /// <param name="contact">The saved contact.</param>
        /// <param name="cancellationToken">Cancels the attempts.</param>
        /// <returns>Whether the node answered and was admitted.</returns>
        /// <exception cref="OperationCanceledException">The restoration was cancelled.</exception>
        private async Task<bool> RestoreContactAsync(SavedContact contact, CancellationToken cancellationToken)
        {
            if (contact.NodeId == _context.NodeId)
            {
                return false;
            }
            foreach (var endpoint in contact.Endpoints)
            {
                foreach (var transport in new[] { _context.Options.PreferredTransport, NodeContext.OtherTransport(_context.Options.PreferredTransport) })
                {
                    var port = endpoint.Port(transport);
                    if (port == 0)
                    {
                        continue;
                    }
                    try
                    {
                        var peer = await _hello.HelloAtAsync(transport, new IPEndPoint(endpoint.NetworkAddress, port), contact.NodeId, cancellationToken)
                            .ConfigureAwait(false);
                        await _assistants.RegisterBootstrapAssistantAsync(peer, cancellationToken).ConfigureAwait(false);
                        return true;
                    }
                    catch (Exception exception) when (PeerExchange.IsPeerFailure(exception) || exception is OperationCanceledException)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        _context.Log(LogLevel.Debug, "A saved routing contact did not answer at one of its endpoints: ", exception);
                    }
                }
            }
            return false;
        }

        /// <summary>Decodes a routing snapshot.</summary>
        /// <param name="snapshot">The exported bytes.</param>
        /// <returns>The saved contacts in their saved order.</returns>
        /// <exception cref="InvalidDataException">The snapshot is malformed.</exception>
        private static List<SavedContact> ReadRoutingSnapshot(ReadOnlyMemory<byte> snapshot)
        {
            using var reader = new Wire(snapshot);
            if (!reader.Tag(ProtocolTags.RoutingSnapshot))
            {
                throw new InvalidDataException("Unsupported routing snapshot version.");
            }
            var count = reader.Long();
            if (count < 0 || count > MaxSnapshotContacts)
            {
                throw new InvalidDataException("Invalid routing snapshot contact count.");
            }
            var contacts = new List<SavedContact>((int)count);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            for (var index = 0; index < count; index++)
            {
                var nodeId = reader.Text(64);
                if (!Crypto.IsHash(nodeId) || !seen.Add(nodeId))
                {
                    throw new InvalidDataException("Invalid or repeated routing snapshot node identifier.");
                }
                var endpointCount = reader.Long();
                if (endpointCount < 1 || endpointCount > DHTPeer.MaxEndpoints)
                {
                    throw new InvalidDataException("Invalid routing snapshot endpoint count.");
                }
                var endpoints = new DHTEndpoint[endpointCount];
                for (var position = 0; position < endpoints.Length; position++)
                {
                    endpoints[position] = DHTEndpoint.Read(reader);
                }
                contacts.Add(new SavedContact(nodeId, endpoints));
            }
            reader.End();
            return contacts;
        }
    }
}
