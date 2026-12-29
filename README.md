# MajDHTNetwork

**English** | [简体中文](README.zh-CN.md)

MajDHTNetwork is an independent **.NET Standard 2.1** class library in the
`MajDHTNetwork` namespace. It distributes files between equal peers in the way
BitTorrent does: content is identified by its **infohash**, a DHT finds the peers
that have it, and every `MajDHTNode` finds, publishes, downloads and serves content
and helps other nodes behind NAT to connect directly. The library has no Unity
assembly dependency and never opens files or directories by itself: every stream is
supplied by the caller. It speaks its own **MajDHT v2** protocol, which is
compatible neither with the BitTorrent network nor with MajDHT v1.

The wire protocol is specified in [PROTOCOL.md](PROTOCOL.md)
([中文](PROTOCOL.zh-CN.md)).

## Contents

- [Highlights](#highlights)
- [Requirements](#requirements)
- [Repository layout](#repository-layout)
- [Build](#build)
- [Quick start](#quick-start)
- [Public API](#public-api)
- [Implementing a node with the protocol API](#implementing-a-node-with-the-protocol-api)
- [Infohashes and integrity](#infohashes-and-integrity)
- [Downloading](#downloading)
- [Encryption](#encryption)
- [Bootstrap and discovery](#bootstrap-and-discovery)
- [TCP, UDP and NAT traversal](#tcp-udp-and-nat-traversal)
- [Custom routing](#custom-routing)
- [Storage, quotas and lifecycle](#storage-quotas-and-lifecycle)
- [Logging](#logging)
- [Memory ownership and allocations](#memory-ownership-and-allocations)
- [Security scope](#security-scope)
- [Testing and validation](#testing-and-validation)
- [Packaging and distribution](#packaging-and-distribution)
- [License](#license)

## Highlights

- **Equal peers.** There are no roles, trackers or privileged servers. Every node
  looks up, publishes, downloads and serves content, stores announcements for others
  and introduces other nodes to each other.
- **Content addressed by infohash.** The infohash authenticates the length, the
  block size and every single block, whichever peer sends it.
- **Swarm downloads.** Nodes serve each block as soon as they verified it, request
  the rarest blocks first and resume interrupted downloads.
- **Encrypted requests.** Every RPC uses fresh ephemeral X25519 agreement,
  HKDF-SHA256 and ChaCha20-Poly1305, with an Ed25519 signature over the envelope
  transcript and plaintext.
- **Two transports.** Length-prefixed TCP and datagram UDP with non-amplifying
  source-address cookies, retries and a bounded replay cache.
- **Observed endpoints only.** No node announces where it listens: a peer's
  endpoint is what the nodes exchanging packets with it observe, and referrals
  carry the referrer's observations alongside the signed contact.
- **Hole punching, no relays.** Any node can introduce two others for TCP or UDP
  hole punching, as in BitTorrent. No node carries traffic for others: every
  request travels directly between its two peers.
- **Dual-stack listeners and endpoint bootstrap.** One node can listen on IPv4 and
  IPv6 at once and join the network through configured bootstrap endpoints.
- **Pluggable storage.** Blocks live behind `IDHTContentStore`; the default
  `MemoryDHTContentStore` is a bounded LRU cache, and applications can supply a
  persistent store.
- **Open protocol API.** The envelope, operation codecs, Merkle, identity-work and
  socket transport types are public, so applications can implement their own node
  and interoperate with `MajDHTNode`.
- **Host-agnostic.** No Unity types, no `System.IO.File`/`FileStream`, structured
  logging through `Microsoft.Extensions.Logging`.

## Requirements

| Item | Value |
| --- | --- |
| Build SDK | .NET 11, selected by `global.json` (`11.0.100`, `rollForward: latestFeature`) |
| Library target | `netstandard2.1`, `LangVersion` 9.0, nullable enabled |
| Test host | `net11.0`, xUnit v3 |
| Direct dependencies | `BouncyCastle.Cryptography` 2.7.0, `Microsoft.Extensions.Logging.Abstractions` 10.0.13 |
| Dependency pinning | `packages.lock.json` (restore with `--locked-mode`) |

## Repository layout

| Path | Contents |
| --- | --- |
| `MajDHTNetwork.csproj` | Library project, package metadata and the explicit `Compile` glob for `src/MajDHTNetwork/**/*.cs`. |
| `MajDHTNetwork.slnx` | Solution containing the library project only. |
| `src/MajDHTNetwork/` | Production sources: node, discovery, content, NAT, protocol and transport. |
| `src/MajDHTNetwork.Tests/` | .NET 11 xUnit v3 test project with real loopback sockets; excluded from the library project. |
| `PROTOCOL.md`, `PROTOCOL.zh-CN.md` | Wire protocol specification (English / Chinese). |
| `IMPLEMENTING.md`, `IMPLEMENTING.zh-CN.md` | Guide to the protocol flows, the public API and building a custom node (English / Chinese). |
| `Publish.ps1` | Release script: build, test, pack, loose-DLL archive and consumer validation. |
| `LICENSE` | MIT license. |
| `global.json`, `packages.lock.json` | SDK selection and pinned dependency graph. |

## Build

```powershell
dotnet restore MajDHTNetwork.csproj --locked-mode
dotnet build MajDHTNetwork.csproj --configuration Release --no-restore
```

The output is `bin/Release/netstandard2.1/MajDHTNetwork.dll` together with an
English XML API documentation file. The test project is a separate project and
is never compiled into the library.

```powershell
dotnet test src/MajDHTNetwork.Tests/MajDHTNetwork.Tests.csproj --configuration Release
```

## Quick start

The application owns the cancellation token, the streams and any persistent
identity storage. The following is the body of an async method.

```csharp
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using MajDHTNetwork;

#nullable enable

// Bind explicit ports on IPv4 and IPv6; use 0 for OS-assigned ports, or null to disable a listener.
await using var provider = new MajDHTNode(new DHTNodeOptions
{
    ListenAddresses = new List<IPAddress> { IPAddress.Loopback, IPAddress.IPv6Loopback },
    TcpPort = 42000,
    UdpPort = 42000
});
await provider.StartAsync(cancellationToken);

// Join through a known node's endpoint; the node returns its signed contact itself.
await using var downloader = new MajDHTNode(new DHTNodeOptions
{
    PreferredTransport = DHTTransport.Udp,
    BootstrapEndpoints = { new IPEndPoint(IPAddress.Loopback, 42000) }
});
await downloader.StartAsync(cancellationToken);
await downloader.BootstrapAsync(cancellationToken);

using var source = new MemoryStream(Encoding.UTF8.GetBytes("verified file content"));
var manifest = await provider.PublishAsync(source, cancellationToken);

// Deliver manifest.InfoHash to the receiver through a trusted application channel.
using var destination = new MemoryStream();
await downloader.DownloadAsync(manifest.InfoHash, destination, cancellationToken);
```

Create an identity once with `DHTIdentity.Create(options.IdentityWorkBits)`, which
searches for a key meeting the network's identity work and can take seconds, and
restore it with `DHTIdentity(seed)` from `ExportSeed()` so the node ID and its
work survive restarts. A node constructed without an identity
creates one itself. Implement `IDHTContentStore` when blocks must outlive the
process.

## Public API

### Node operations

| Member | Purpose |
| --- | --- |
| `MajDHTNode(DHTNodeOptions?, DHTIdentity?, IDHTContentStore?, IDHTRoutingTable?, IDHTRouteSelector?, IDHTContentFallback?)` | Creates a node; every argument is optional and defaults are created internally. |
| `StartAsync(CancellationToken)` | Binds listeners once and starts a background bootstrap when endpoints are configured; the token is a lifetime token. |
| `StopAsync()`, `DisposeAsync()`, `Dispose()` | Idempotent shutdown; a stopped instance cannot be restarted. |
| `NodeId`, `LocalContact`, `LocalPeer`, `KnownPeers` | Local identity fingerprint, local signed contact, that contact paired with the local listener endpoints for out-of-band handover, and the current routing peers at their observed endpoints. |
| `BootstrapAsync(CancellationToken)` | Contacts every configured bootstrap endpoint and returns how many answered. |
| `AddPeerAsync(IPEndPoint, DHTTransport? preferredTransport, CancellationToken)` | Contacts one node at an address and port, trying the given transport first, admits it and returns it at the endpoint that answered. |
| `ExportRoutingTable()` | Exports the identities and observed endpoints of the current routing contacts for persistence; usable at any time. |
| `RestoreRoutingTableAsync(ReadOnlyMemory<byte>, CancellationToken)` | Re-contacts the nodes of an exported routing table, admits those that still answer under their saved identity and returns how many did. |
| `FindNodesAsync(string routingId, CancellationToken)` | Iterative XOR-distance lookup. |
| `FindPeersAsync(string infoHash, CancellationToken)` | Finds the peers that announced content. |
| `GetManifestAsync(string infoHash, CancellationToken)` | Gets the authenticated manifest from this node or the swarm, or null when no reachable peer has it. |
| `PublishAsync(Stream, CancellationToken)` | Stores, serves and announces a stream and returns its `DHTManifest`. |
| `PublishAsync(DHTManifest, ReadOnlyMemory<byte> leaves, CancellationToken)` | Serves and announces content whose blocks are already in the content store from its Merkle leaves, without reading it; returns how many nodes accepted the announcement. |
| `ImportContentAsync(DHTManifest, Stream, CancellationToken)` | Verifies a local copy against a known manifest, serves and announces it; returns how many nodes accepted the announcement. |
| `AnnounceAsync(string infoHash, CancellationToken)` | Announces served content again at once; returns how many nodes accepted it. |
| `StopProviding(string infoHash)` | Stops serving and announcing content; returns whether it was served. |
| `DownloadAsync(string infoHash, Stream, CancellationToken)` | Downloads and verifies content and returns its manifest. |
| `StartDownload(string infoHash, Stream, byte[]? resumeState, IReadOnlyList<IPEndPoint>? initialPeers)` | Starts or resumes a download in the background, optionally from known peer endpoints, and returns a `DHTDownload` with its progress and exportable state. |
| `ReadBlockAsync(DHTManifest, DHTPeer, int index, CancellationToken)` | Reads and verifies a single block from one peer. |
| `RegisterTraversalAsync(DHTPeer traversal, CancellationToken)` | Registers this node with another one, which then introduces peers to it, and keeps the registration alive. |
| `TryPunchAsync(DHTPeer peer, DHTPeer traversal, DHTTransport, CancellationToken)` | Attempts a direct TCP or UDP route to a peer that is registered with the given node. |
| `PeerStatistics`, `GetPeerStatistics(string nodeId)` | Packet-loss statistics per peer and route collected during the node lifetime. |

### `DHTNodeOptions` defaults

| Option | Default |
| --- | --- |
| `ListenAddresses` | `{ IPAddress.Loopback }` (one or two entries, at most one per address family) |
| `BootstrapEndpoints` | empty (at most sixteen) |
| `TcpPort`, `UdpPort` | `0` (OS-assigned); `null` disables that listener |
| `PreferredTransport` | `DHTTransport.Tcp` |
| `BucketSize` | `8` |
| `LookupParallelism` | `3` |
| `MaxLookupQueries` | `64` |
| `MaxConcurrentRequests` | `32` |
| `MaxSwarms` | `1024` infohashes for which the node stores the announcements of others |
| `MaxFileSize` | `1 GiB` |
| `BlockSize` | `16384` (1 KiB–32 KiB accepted) |
| `MaxLocalLeaves` | `131072` total Merkle leaves of served content (1–16,777,216 accepted) |
| `IdentityWorkBits` | `12` (0–20 accepted; must match across the network) |
| `DisjointLookupPaths` | `3` (1–8 accepted) |
| `MaxConcurrentBlockRequests` | `8` (1–64 accepted) |
| `MaxBlockRequestsPerPeer` | `2` (1–16 accepted) |
| `DownloadStallTimeout` | `60 s` (100 ms–1 h; a download fails after this time without a new block) |
| `HaveRefreshInterval` | `2 s` (50 ms–5 min; how often incomplete peers are asked for their blocks) |
| `PeerRefreshInterval` | `30 s` (50 ms–1 h; how often a download looks up more peers and asks its peers for others) |
| `RequestTimeout` | `5 s` |
| `UdpAttempts` | `3` within one `RequestTimeout` |
| `MaintenanceInterval` | `5 min` |
| `BucketRefreshInterval` | `15 min` (1 s–24 h; how long a routing distance bucket may go without a lookup before maintenance refreshes it) |
| `RepublishInterval` | `30 min` (1 s–45 min accepted) |
| `EnableNatTraversal` | `true` (register with other nodes and punch; the node introduces others either way) |
| `NatTraversalTimeout` | `5 s` |
| `NatPollInterval` | `1 s` |
| `NatRegistrationLifetime` | `30 s` (must cover at least three poll intervals) |
| `NatKeepAliveInterval` | `15 s` (50 ms–25 s; longest idle gap of a punched route before a keepalive Ping) |
| `MaxNatRegistrations` | `256` (hosted traversal registrations and retained direct routes, each) |
| `MaxTraversalNodes` | `4` (1–16 accepted) |
| `Logger` | `NullLogger.Instance` |

### Value types and contracts

| Type | Key members |
| --- | --- |
| `DHTIdentity` | `DHTIdentity()`, `DHTIdentity(ReadOnlySpan<byte> seed)`, `NodeId`, `PublicKey`, `ExportSeed()`, `ExportSeed(Span<byte>)`, `IdentityWork`, `Create(int workBits, CancellationToken)` |
| `DHTManifest` | Describes content: `InfoHash`, `Length`, `BlockSize`, `BlockCount`, `MerkleRoot`, `BlockLength(int)`, `Encoded`, `ToBytes()`, `Parse(ReadOnlySpan<byte>)`, `DHTManifest(long length, int blockSize, string merkleRoot)` |
| `DHTDownload` | A running download: `Manifest`, `BlockCount`, `CompletedBlocks`, `Completion`, `ExportStateAsync(CancellationToken)`, `DisposeAsync()` |
| `DHTContact` | The signed contact: `NodeId`, `Hints`, `IdentityWork`, `Sequence`, `ExpiresAt`, `IsExpired`, `Encoded`, `Create(...)`, `Parse(ReadOnlyMemory<byte>)`, `SameAdvertisement(DHTContact)` |
| `DHTPeer` | A contact at the endpoints observed for it: `Contact`, `Endpoints`, the contact's members, `DHTPeer(DHTContact, IReadOnlyList<DHTEndpoint>)`, `Observed(DHTContact, DHTTransport, IPEndPoint)`, `Create(DHTIdentity, IPAddress, int tcpPort, int udpPort)`, `WithContact`, `WithEndpoint`, `Merge`, `SameEndpoints`, `WasObservedAt`, `Write`, `Read` |
| `DHTTraversalNode` | A node that can introduce its registrants, as named in a hint: `NodeId`, `Endpoints`, `FromPeer(DHTPeer)` |
| `DHTEndpoint` | An observed endpoint: `DHTEndpoint(IPAddress, int tcpPort, int udpPort)`, `Observed(DHTTransport, IPEndPoint)`, `Address`, `TcpPort`, `UdpPort`, `Port(DHTTransport)`, `ToIPEndPoint(DHTTransport)`, `Merge`, `Write`, `Read` |
| `IDHTContentStore` | `PutAsync(string blockHash, ReadOnlyMemory<byte>, CancellationToken)`, `GetAsync(string blockHash, CancellationToken)` |
| `IDHTContentFallback` | `TryAcquireAsync(string infoHash, CancellationToken)`; makes requested but locally unavailable content available on demand |
| `MemoryDHTContentStore` | `MemoryDHTContentStore(long capacity = 64 MiB, int maxEntries = 65536)` |
| `IDHTRoutingTable` | `Initialize(string localNodeId, int bucketSize)`, `Observe(DHTContact, DHTEndpoint? observed)`, `ReportFailure(string nodeId)`, `Closest(string routingId, int count)` |
| `KademliaDHTRoutingTable` | `KademliaDHTRoutingTable(int maxPerNetworkInBucket = 2, int maxPerNetwork = 10)`; default table of 256 XOR buckets with per-network limits |
| `IDHTRouteSelector` | `SelectDirectRoutes(DHTPeer, DHTRouteContext)`, `SelectTraversalNodes(DHTPeer, IReadOnlyList<DHTTraversalNode> registeredTraversalNodes, DHTRouteContext)` |
| `DefaultDHTRouteSelector` | Default route selection described in [Custom routing](#custom-routing) |
| `DHTRouteContext` | `PreferredTransport`, `AlternateTransport`, `NatTraversalEnabled`, `GetPeerStatistics(string)`, `PacketLossRate(string)`, `PacketLossRate(string, DHTDirectRoute)` |
| `DHTPeerStatistics` | `NodeId`, `SentPackets`, `LostPackets`, `PacketLossRate`, `LastUpdated`, `Routes`, `GetRoute(IPEndPoint, DHTTransport)` |
| `DHTRouteStatistics` | `Endpoint`, `Transport`, `SentPackets`, `LostPackets`, `PacketLossRate`, `LastUpdated` |
| `DHTDirectRoute` | `Endpoint`, `Transport` |
| `DHTTransport` | `Tcp`, `Udp` |

## Implementing a node with the protocol API

`MajDHTNode` is one implementation of the MajDHT v2 protocol, not a mandatory
one. Everything it uses to speak the protocol is public, so an application can
write its own participant, whether a minimal client, a specialised index or a
port of the node logic, and interoperate with reference nodes. The wire format
is specified in [PROTOCOL.md](PROTOCOL.md); the types below implement it and
are exactly the ones the reference node uses, so a custom node encodes and
verifies messages the same way. [IMPLEMENTING.md](IMPLEMENTING.md) explains the
protocol flows, what each public type means, how to extend `MajDHTNode` through
its constructor, and how to build an independent node step by step.

| Type (`MajDHTNetwork.Protocol` unless noted) | Purpose |
| --- | --- |
| `Wire` | Canonical encoder over a pooled buffer and zero-copy decoder: `PutByte`/`Byte`, `PutLong`/`Long`, `Put`/`Bytes(limit)`, `PutText`/`Text(limit)`, `PutRaw`, `PutDigest`/`Digest`, `Tag`, `End`, `WrittenMemory`, `ToArray`, `MaxPacket`. |
| `Operation` | The operation byte: `Ping`, `Find`, `Announce`, `Block`, `Have`, `Traversal`, `Punch`, `Hello`; responses set bit 7. |
| `Packet` | One request or response: `Packet(sender, requestId, kind, body)`, `Seal(identity, recipient)`, `SealHello(identity)`, `Open(identity, envelope)`, `Sender`, `RequestId`, `Kind`, `Body`, `RequestIdLength`. |
| `ResponseStatus` | The status wrapper of every response body: `WriteSuccess`, `WriteRejection`, `ReadResult`, which throws `RequestRejectedException` for a rejection. |
| `FindMessage`, `FindMode`, `FindRequest`, `FindResponse`, `PeerList` | Find request and result codecs with bounded, independently verified peer lists: each entry is a signed contact with the responder's observed endpoints. |
| `AnnounceMessage`, `LeaveMessage`, `HaveMessage`, `HaveMode`, `HaveRequest`, `HaveResponse`, `SwarmChanges`, `Bitfield` | Announce, Leave and Have codecs; `HaveMessage.ReadResponse` checks the manifest against the requested infohash and the bitfield against the manifest. |
| `BlockMessage`, `BlockRequest`, `BlockResponse` | Block codec; `BlockMessage.ReadResponse` verifies block length, position and Merkle proof against the requester's manifest. |
| `TraversalMessage`, `TraversalAction`, `TraversalIntroduction`, `PunchMessage`, `ObservedEndpoint` | Registration, introduction and punch codecs for direct connections through NAT. |
| `MerkleTree` | Domain-separated leaf and parent hashing: `Leaf`, `AppendLeaf`, `Root`, `Count`, `LeafId`, `WriteProof`, `Proof`, `Verify`, `VerifyLocal`; `MerkleTree(DHTManifest)` starts empty and learns blocks with `Add`. |
| `Crypto` | `Hash`, `HashPrefixed`, `Hex`, `HexTo`, `ParseHash`, `IsHash`, `AsciiEquals`, `Random`, `Fill`, `Shuffle`, `Verify`, `Hkdf` and the digest, agreement-key, nonce and tag lengths. |
| `IdentityPuzzle` | The Argon2id identity work: `Evaluate`, `Work`, `Remember`, `Search` and its parameters. |
| `ProtocolTags`, `NetworkScope`, `XorDistanceComparer` | Canonical labels, address scope and network-prefix rules, XOR distance ordering. |
| `OwnedMemory`, `OwnedPacket`, `PooledBuffer` | Ownership of the pooled frames that received envelopes borrow. |
| `MajDHTNetwork.Transport.SocketTransport`, `DHTEnvelopeHandler`, `TransmissionCounter` | TCP framing, UDP cookies and retries, listeners and sessions: `SocketTransport(options, handler)`, `Bind`, `Run`, `ExchangeAtAsync`, `PunchAsync`, `TcpPort`, `UdpPort`, `PortFor`, `Stop`, `DisposeAsync`. |
| `DHTContact`, `DHTPeer`, `DHTEndpoint`, `DHTManifest`, `DHTIdentity`, `DHTNodeOptions` (root namespace) | `DHTContact.Create`, `Parse`, `Encoded`, `NodeHash`, `SigningKey`, `AgreementKey`, `SameAdvertisement`; `DHTPeer.Write`, `Read`, `Observed`; `DHTEndpoint.Write`, `Read`; `DHTManifest.Encoded`, `Parse`; `DHTIdentity.Sign`, `SignTo`, `AgreementPublicKey`, `NodeHash`, `NextSequence`; `DHTNodeOptions.Snapshot`. |

A node implementation receives envelopes through a `DHTEnvelopeHandler`, opens
them with `Packet.Open`, reads the body with the operation's codec, writes the
result and the `ResponseStatus` wrapper into a `Wire`, and seals the reply to
the authenticated sender. The transport releases the received frame when the
handler's task completes, so anything kept from a request must be copied.
Requests are sent with `Packet.Seal` and `SocketTransport.ExchangeAtAsync`; the
caller authenticates the response sender, operation and request identifier
before reading the result. The identity work, replay cache, routing admission,
quotas and Sybil policies described in this document are node policies, not
codecs: a custom node applies its own.

```csharp
using System;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using MajDHTNetwork;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

// A participant that answers Ping and Hello and serves nothing else.
var identity = new DHTIdentity();
DHTPeer self = null!;
var transport = new SocketTransport(new DHTNodeOptions { UdpPort = null }, (envelope, kind, source, token) =>
{
    var request = Packet.Open(identity, envelope);
    using var result = new Wire();
    using var body = new Wire();
    try
    {
        using var reader = new Wire(request.Body);
        switch ((Operation)request.Kind)
        {
            case Operation.Ping:
            case Operation.Hello:
                reader.End();
                break;
            default:
                throw new IOException("Unsupported operation.");
        }
        ResponseStatus.WriteSuccess(body, result.WrittenSpan);
    }
    catch (Exception)
    {
        ResponseStatus.WriteRejection(body);
    }
    var reply = new Packet(self, request.RequestId, (byte)(request.Kind | 128), body.WrittenMemory);
    return Task.FromResult<ReadOnlyMemory<byte>>(reply.Seal(identity, request.Sender));
});
transport.Bind();
self = DHTPeer.Create(identity, IPAddress.Loopback, transport.TcpPort, 0);
transport.Run();
```

The test project's `MinimalProtocolNode` is a complete example built only on
this API: it serves a file, indexes announcements, downloads from reference
nodes and is discovered and downloaded from by them.

## Infohashes and integrity

A `DHTIdentity` owns a 32-byte secret seed. Construct it from a previously saved
`ExportSeed()` to retain the node ID across restarts. The caller must persist this
secret securely using the application's storage layer. Signed contacts contain only
public material. The identity authenticates a node, not the content it publishes.

A `DHTManifest` describes content: its length, its block size and the Merkle root of
its blocks. The SHA-256 of the manifest's encoding is the **infohash**, 64 lowercase
hexadecimal characters that identify the content and determine which nodes store its
announcements. The same bytes at the same block size always have the same infohash,
whoever publishes them.

A receiver checks the manifest against the infohash and then every block's exact
length and Merkle position before writing it, so it needs to trust neither the peers
nor a digest of the complete file. Peers recheck their own content store before
serving a block. **The infohash itself must come from a trusted channel**, such as an
application server, a signed list or a configuration file: whoever chooses the
infohash chooses the content.

### Names, updates and withdrawal

The network knows neither names nor versions. An application that needs them maps
names to infohashes itself and authenticates that mapping. To update a file, publish
the new content and distribute its new infohash; the old infohash keeps meaning the
old content.

`StopProviding(infoHash)` stops this node from serving and announcing content. It tells
the peers it recently exchanged blocks with in the background; other nodes forget its
announcement within an hour. Nothing withdraws content from the
network: other nodes keep the copies they serve, as in BitTorrent.

### Serving existing content

`ImportContentAsync(manifest, stream)` reads a local copy, for example a file kept
across restarts, checks it against the manifest, serves it and announces this node,
without downloading anything. `PublishAsync(manifest, leaves)` does the same from the
persisted Merkle leaves of blocks the content store already holds, without reading
them (see [Publishing many files](#publishing-many-files)). Persist
`manifest.ToBytes()` and restore it with `DHTManifest.Parse`.

A node constructed with an `IDHTContentFallback` asks it whenever a peer requests an
infohash that is not served locally; the fallback can import a local copy or download
the file, after which the request is answered. The request waits only within its own
timeout, so the fallback should bound its wait and let longer work continue in the
background; the peer otherwise turns to other peers. **Any node can ask for any
infohash**, so an implementation must cheaply decline infohashes it does not know
before it does any work. It must be thread-safe and should coalesce concurrent
requests for the same content.

## Downloading

`DownloadAsync(infoHash, stream)` finds the swarm, gets the manifest and requests
blocks from several peers at once. The destination must be writable and **seekable**,
because blocks arrive in any order; the content starts at the stream's current
position, and the position is behind the content afterwards. The method throws
`IOException` when no peer supplies the manifest.

- **Serving while downloading.** The node announces itself when the download starts
  and serves every block as soon as it verified and stored it. A failed or cancelled
  download stops serving the content.
- **Rarest first.** The node requests the blocks that the fewest peers have first, at
  random among equals. When every available block is requested, it asks a second peer
  for the last ones, so a slow peer does not delay the end.
- **Choosing peers.** At most `MaxConcurrentBlockRequests` blocks are in flight in
  total and at most `MaxBlockRequestsPerPeer` per peer. Among the peers with a free
  slot, those with lower measured packet loss, fewer requests in flight and fewer
  failures come first. Over TCP one connection carries one request at a time, so
  parallelism mainly comes from using several peers.
- **Peer exchange.** The peers of a swarm tell each other whom they recently met, as in
  BitTorrent, so a download also finds peers that no lookup returns. A node that takes
  part in a download is therefore named to others; one that only calls
  `GetManifestAsync` is not. Named peers serve the current download only and enter the
  routing table once they answered this node themselves. Peers also tell each other who
  left or stopped answering, so the others do not go on trying it.
- **Bad and lost peers.** A peer that sends a false block is ignored for the rest of
  the download. One that refuses three blocks or cannot be reached is dropped until it
  is found again.
- **Waiting.** The node asks incomplete peers for new blocks every
  `HaveRefreshInterval` and looks for more peers every `PeerRefreshInterval`. The
  download fails with `IOException` once no block arrived for `DownloadStallTimeout`.

A node downloads the same infohash only once at a time. A second attempt throws
`InvalidOperationException`.

There are no upload limits besides `MaxConcurrentRequests`, and no choking or
tit-for-tat as in BitTorrent.

### Starting from known peers

An application that knows where some peers listen, for example from a link that carries
their addresses with the infohash, passes up to sixteen endpoints to `StartDownload`:

```csharp
await using var download = node.StartDownload(infoHash, file, initialPeers: new[] { new IPEndPoint(address, port) });
var manifest = await download.Completion;
```

The node contacts them while it searches the DHT and uses whatever answers first. One
reachable peer is enough even if this node knows no other node and has no bootstrap
endpoints, because the peers of a swarm introduce each other. It needs neither all the
blocks nor a known identity: the infohash authenticates the content. An endpoint must
be a unicast IP address with a port, which both transports are tried at; resolve host
names yourself. Endpoints that do not answer delay nothing. As long as a named peer
does not take part, the node tries its endpoint again every `PeerRefreshInterval`, or
every `HaveRefreshInterval` while the download has no peer at all.

This does not replace the DHT, which goes on running at the same time, and a named node
that answers enters the routing table as usual.

### Progress and resuming

`StartDownload` runs a download in the background. Export its state, persist it next
to the destination and pass both to `StartDownload` later to continue:

```csharp
await using (var download = node.StartDownload(infoHash, file))
{
    // Report download.CompletedBlocks out of download.BlockCount meanwhile.
    await Task.WhenAny(download.Completion, stopRequested);
    if (!download.Completion.IsCompletedSuccessfully && download.Manifest != null)
    {
        await SaveStateAsync(await download.ExportStateAsync());
    }
}

// Later, with the same file reopened for reading and writing at the same position:
await using var resumed = node.StartDownload(infoHash, file, await LoadStateAsync());
var manifest = await resumed.Completion;
```

`ExportStateAsync` flushes the destination first, so the state never lists a block
that was not written; it works while the download runs and after it ended, as long as
the stream is open. Export the state repeatedly to survive a crash. The state contains
no content and takes about 32 to 64 bytes per block.

The state also lists where up to sixteen peers last answered the download, except those
reached through a punched hole only. The resumed download contacts them like the
endpoints passed as `initialPeers`, which come first, so it can go on without the DHT.
The infohash authenticates everything in the state but these endpoints; a digest reveals
accidental damage to them, not manipulation. Keep the state where others can neither
change it, or they choose whom your node contacts, nor read it, because it contains IP
addresses of other nodes.

To resume, the stream must also be readable and stand where the content starts. The
node reads the listed blocks back, verifies and serves the intact ones, and downloads
only blocks that are missing or were altered. `StartDownload` throws
`InvalidDataException` if the state is damaged, belongs to another infohash or has the
format of an earlier version; start without a state then.

`GetManifestAsync`, `FindPeersAsync` and `ReadBlockAsync` are the building blocks for
applications that manage transfers themselves:

```csharp
var block = await downloader.ReadBlockAsync(manifest, peer, 0, cancellationToken);
```

### Peer statistics

For its whole lifetime a node records, per peer and per route (endpoint and
transport), how many request transmissions it sent and how many received no
response before their attempt timeout. Every UDP retransmission and TCP attempt
counts; hole-punching probes do not. `GetPeerStatistics(nodeId)` and
`PeerStatistics` return immutable `DHTPeerStatistics` snapshots whose
`PacketLossRate` is `LostPackets / SentPackets`, with a per-route breakdown in
`Routes` and `GetRoute(endpoint, transport)`. At most 4,096 peers and 16 routes
per peer are retained, evicting the least recently updated entry. Route
selection and download scheduling use these rates.

## Encryption

Every request and response uses fresh ephemeral X25519 agreement, HKDF-SHA256
and ChaCha20-Poly1305, with an Ed25519 signature covering the envelope transcript
and plaintext. The recipient's signed contact binds its long-lived agreement
public key to its node identity. The random request ID, operation, recipient,
version and sender are authenticated. Responses must match the expected final
node, operation and 128-bit request ID. Messages allow at most two minutes of
clock skew; synchronize node clocks.

The design encrypts to long-lived recipient keys and **does not provide full
forward secrecy** against later compromise of an identity seed. Fresh ephemeral
sender keys do not change this property. It has not undergone an independent
cryptographic audit.

When direct access fails, a node asks a third one to introduce a direct TCP or UDP
path (see [TCP, UDP and NAT traversal](#tcp-udp-and-nat-traversal)) and sends the
request over it. No third node ever receives the request or its response, not even in
encrypted form; it learns which peers want to connect and at which endpoints. This is
not anonymous routing.

## Bootstrap and discovery

Any running node can serve as a bootstrap node. There is no privileged bootstrap
role, central directory or built-in hardcoded server. List the endpoints of known
nodes in `DHTNodeOptions.BootstrapEndpoints`; `StartAsync` contacts them in the
background, maintenance retries them while the routing table is empty, and
`BootstrapAsync` contacts them explicitly and returns how many answered. Each
endpoint answers a signed Hello request with its signed contact. A bootstrap
introduces known contacts and a bounded iterative XOR-distance lookup discovers more
nodes. An offline node can publish locally; `AnnounceAsync` or automatic maintenance
announces the content after peers become available. Publication returns the manifest
even when no other node accepted the announcement; a warning is reported through the
optional logger.

`AddPeerAsync(endpoint, preferredTransport)` does the same for one endpoint learned at
run time, for example an address a user typed or one the application received through
its own channel: it sends the Hello through the given transport first (the node's
`PreferredTransport` when null), then through the other transport at the same port if
the first does not answer, admits the node that answered, registers with it for
introductions, discovers neighbors and returns the node at the endpoint that answered.
It throws `IOException` when neither transport answers.

An endpoint does not identify a node: whoever answers at a configured or added
endpoint becomes the first contact. Configure bootstrap endpoints and add peers
only from trusted sources.

A lookup follows several paths and keeps `LookupParallelism` queries of each in
flight. A node that is silent for a second no longer holds up its path, although a
late answer still counts, so a few unreachable nodes in the routing table cost about a
second rather than their full request timeouts.

### Persisting the routing table

`ExportRoutingTable()` returns a small snapshot of the identities and observed
endpoints of the current routing contacts, nearest first; it works before the
node starts and after it stopped, and the library never writes it anywhere
itself. After a restart, `RestoreRoutingTableAsync(snapshot)` on a running node
sends a Hello to every saved endpoint, at most sixteen contacts at a time, admits
each node that still answers under its saved identity, registers with the first
of them when NAT traversal is enabled, and then
discovers the current neighbors; it returns how many contacts were admitted.
Endpoints that no longer
answer, or now answer under another identity, are skipped, so an old snapshot
costs a few request timeouts and nothing else. A malformed snapshot throws
`InvalidDataException`. Contact leases last at most a day, which is why the
snapshot keeps endpoints rather than signed contacts. Restoring and bootstrapping
combine freely: a node with a snapshot and bootstrap endpoints contacts both.

### Publishing many files

Publications read, hash and store their streams concurrently. Each announcement looks
up the nodes near the infohash and sends its Announce requests to them in parallel.
Announcements are admitted one slot at a time so that their requests, together with
those of other work, stay within `MaxConcurrentRequests` outgoing exchanges. The
number in flight is `MaxConcurrentRequests` divided by the product of
`DisjointLookupPaths` and `LookupParallelism`: three with the defaults, so raise
`MaxConcurrentRequests` for more.

Other nodes forget an announcement after an hour. Each `MaintenanceInterval` the node
therefore starts a reannouncement pass, unless the previous one is still running, over
the content that was last announced at least `RepublishInterval` ago (30 minutes by
default), so a pass during a long bulk publication does not repeat the announcements
it just made. While a publication, import or explicit announcement waits for or holds
a slot, and for one second after the last one ends, the pass yields: it starts no
reannouncement. Content stops yielding once its last accepted announcement is 45
minutes old; the pass handles the content closest to that point first, and content
that was announced meanwhile is skipped. The pass runs apart from the maintenance
loop, which keeps renewing the contact and pruning on time. When this node's hints
change, it reannounces all content after five seconds. With 35,000 files, the default
`RepublishInterval` takes about 20 reannouncements per second.

A publisher with many files need not read them again after a restart. Besides the
blocks themselves, all the node needs to serve a file is its manifest and its leaves:
the 32-byte block digests `MerkleTree.Leaf` computes, concatenated in block order. An
application that keeps its blocks in a persistent `IDHTContentStore` and persists
both can resume serving with `PublishAsync(manifest, leaves)`, which does not read the
content. It checks the leaves against the manifest's block count and Merkle root, but
not that the blocks are present. A block that turns out to be missing or altered is no
longer offered to other peers until the content is published or imported again.

`ListenAddresses` takes one address, or one IPv4 and one IPv6 address for
dual-stack listeners on the same configured ports; wildcard addresses are
allowed. Arbitrary TCP/UDP ports, equal or separate TCP/UDP port numbers, and
independently enabled TCP and UDP listeners are supported. A signed contact
never names the node's own endpoints: every node sends from its listening
ports, so the nodes it talks to observe where it can be reached, keep up to four
observed addresses per contact with their TCP and UDP ports, and pass them on in
referrals. `LocalPeer` pairs the local contact with the listener endpoints for
handing it to another process on the same host. Outgoing requests try the
destination's observed endpoints, most recently observed first, each with the
preferred transport and then the alternative. Host names, external STUN servers
and UPnP are outside this library.

### Sybil resistance

An open DHT cannot stop one party from creating many identities, but MajDHT
makes them costly and limits what they can reach:

- **Identity work.** An identity's `IdentityWork` is the number of leading zero
  bits of a memory-hard Argon2id hash (1 MiB) of its node digest. There is no
  separate nonce: the work belongs to the key, so creating an identity means
  generating keys until one qualifies, and grinding a node ID towards a chosen infohash
  costs a full puzzle for every candidate. A node's identity must reach
  `IdentityWorkBits` (default 12, a one-time cost of seconds to tens of seconds
  that persists with the seed), and nodes reject requests, responses, referrals
  and introductions below it. Each identity is evaluated once per
  process; at most 128 unknown identities are evaluated per second, so floods of
  fresh identities cannot exhaust the CPU. All nodes of one network must use the
  same value.
- **Verified admission.** A contact enters the routing table only at an endpoint
  this node observed itself: the endpoint that answered a request, or the source
  of an inbound request once the sender answered a Ping at that source, at most
  16 verifications at a time and eight per source network per minute. A known
  node that sends from a new source, such as after a restart on another port,
  is verified there again and learned at its new endpoint. Referred
  endpoints are tried but never admitted on the referrer's word. Peers reachable
  only through punched routes are used but never referred to others.
- **Network diversity.** The routing table keeps at most two contacts per IPv4
  /24 or IPv6 /32 in a bucket and ten in total. For each infohash a node lists at most
  64 peers and at most three per such network, counted by observed source addresses.
  Loopback, private and link-local peers are exempt, so LANs keep working.
- **Randomized selection.** Lookups return random peers of a swarm, and nodes
  register with random routed nodes for introductions, so identities ground near a
  target cannot predictably capture these places.
- **Disjoint lookups.** Each lookup follows `DisjointLookupPaths` paths that never
  query the same node and each have their own share of `MaxLookupQueries`, then
  merges them. Sybil referrals can exhaust the paths they capture, but a peer
  reached by any honest path is still found.

## TCP, UDP and NAT traversal

Nodes behind NAT need no configuration, and the library does not classify them: a node
that cannot be reached directly is noticed because it does not answer. Then hole
punching is tried, for which any third node can act as the **Traversal** node. It knows
the observed TCP and UDP endpoints of the peers registered with it, and introduces two
of them to each other so that both send packets at the same time. It never relays
traffic.

Each node keeps itself registered with its bootstrap nodes, and with random routed
nodes while fewer than two of these sessions are live. Its signed contact names up to
three of them as hints, so requesters know who can introduce it. The registering node
sends from its listening ports, and the other side observes the actual source address
and port of each authenticated request. Registrations are refreshed every second, which
also fetches pending introductions. A requester that cannot dial a peer registers with
the hinted nodes right before it asks for the introduction; this takes no
`MaxTraversalNodes` slot. Downloads do all this automatically. An application can also
do it explicitly for a particular transport:

```csharp
await provider.RegisterTraversalAsync(traversalPeer, cancellationToken);
var connected = await downloader.TryPunchAsync(providerPeer, traversalPeer,
    DHTTransport.Udp, cancellationToken);
```

Use `DHTTransport.Tcp` to request TCP simultaneous open. The Traversal node
distributes both observed endpoints and a random, expiring 128-bit ticket. Each
peer probes from its bound listening port. A valid direct probe must match the
ticket, peer identity, transport and observed endpoint; ordinary requests then
use the authenticated direct route. TCP retains the established connection for
further requests. Successful direct transfers can continue while the Traversal
node is offline. Both peers keep a punched route open while it lives: when it
has been idle for about `NatKeepAliveInterval` (15 seconds by default), each
sends an authenticated Ping over it, so NAT mappings, firewall state and the TCP
session do not expire between transfers. A route that stops answering two
keepalives in a row is dropped, and the next request selects its routes anew at
once. The session loops, keepalives and outstanding probes drain during
`StopAsync`.

Hole punching requires a local listener for the transport being punched,
because the outgoing probe must reuse that listener's port. Set
`EnableNatTraversal = false` to disable registration and punching; the node still
introduces others, subject to its registry limits. Defaults are a five-second
traversal budget, one-second polling interval, 30-second lease, at most four
maintained Traversal nodes per client, and 256 registrations hosted per node.
Introduction queues are bounded by `MaxConcurrentRequests`, and active tickets by four
times that value. Lookups and announcements are never punched, because other nodes can
answer them instead.

A peer behind an endpoint-dependent (symmetric) NAT mapping cannot be punched,
because it reaches every destination from another port. If the requester accepts
packets from any port, the same introduction makes that peer **connect in
reverse**: it dials the requester, which accepts the unexpected source port only
for the introduced identity, ticket, transport and address. The requester then sends
its own probe back to that source and uses the path once the peer has answered it, so a
replayed probe can neither redirect traffic nor capture the route.

This is best-effort traversal: endpoint-dependent NAT mappings, blocked UDP, TCP
stacks or firewalls that reject simultaneous open, and router policies can
prevent a direct path. If punching through one Traversal node fails, or succeeds
but the following request fails, the requester tries the other transport and then
the next Traversal node. When none opens a usable path the download goes on with other
peers: **two peers that can neither dial nor punch each other, in either direction,
cannot communicate**, which typically concerns two peers behind symmetric NATs. Such
peers get content only from others they can reach, so a network should include some
nodes with an open port. To open one, forward it on the router and set `TcpPort` and
`UdpPort` to it; nothing else has to be configured.

## Custom routing

Two routing decisions can be replaced when constructing a node:

```csharp
await using var node = new MajDHTNode(options, identity, store,
    routingTable: new KademliaDHTRoutingTable(), routeSelector: new MyRouteSelector());
```

- **`IDHTRoutingTable`** decides which authenticated contacts are kept as lookup hops
  and which are returned, with their observed endpoints, as nearest to a target. The
  node calls `Initialize` exactly once, so pass a new table to each node. It only passes
  authenticated contacts to `Observe`, with the endpoint at which this node exchanged an
  authenticated packet with the contact, or null when it only refreshes a known contact;
  it calls `ReportFailure` when a node does not answer, and discards expired, duplicate
  and local peers that `Closest` returns. The default `KademliaDHTRoutingTable` keeps
  256 XOR buckets of `BucketSize` contacts. It removes a contact after three failures in
  a row, replaces only failing contacts in a full bucket, keeps as many further verified
  contacts per bucket to fill places that become free, merges new observations into a
  contact's endpoints, and admits at most two contacts per globally routed network in a
  bucket and ten in the table.
- **`IDHTRouteSelector`** decides how a destination is reached. It returns the
  ordered direct attempts (endpoint and transport) and, after they all fail, the
  ordered Traversal nodes to punch through. The `DHTRouteContext` reports the
  preferred transport, whether NAT traversal is enabled and the packet-loss
  statistics. A selector may be shared between nodes.

`DefaultDHTRouteSelector` dials a destination's observed endpoints, most recently
observed first. It then punches through the Traversal nodes the destination hints,
followed by those this node is registered with itself.
Within each of these tiers, routes and Traversal nodes with a lower measured packet
loss come first; untried routes count as lossless, and equal rates keep the
preferred transport and routing order first. Custom selectors read the same
measurements through `DHTRouteContext.GetPeerStatistics` and
`DHTRouteContext.PacketLossRate`.

Both implementations must be thread-safe, return quickly and perform no network I/O.
Routes are attempts, not trust decisions: every response is authenticated against the
destination's identity whichever route carried it. Authenticated routes learned through
punching or hosted traversal registrations are always tried before the selected direct
routes. The node attempts at most sixteen direct routes and thirty-two Traversal nodes
and skips itself and the destination as Traversal nodes.

## Storage, quotas and lifecycle

`IDHTContentStore` stores raw blocks by their domain-separated Merkle leaf hash.
Implementations must be thread-safe, honor cancellation and retain stable read
snapshots. `PutAsync` must copy input if it retains the data after returning. The
node independently verifies store reads, even for custom stores.

The default `MemoryDHTContentStore` is an LRU cache bounded to 64 MiB and 65,536
entries. It can evict old blocks, which the node then no longer offers to others. For
durable publication or files larger than this cache, supply an application-owned
persistent store. In a MajdataPlay host, implement it with
`MajdataPlay.IO.Storage.FileSystem`. The library uses `System.IO.Stream` and memory
streams only; it never uses `System.IO.File`, `System.IO.Directory` or `FileStream` for
filesystem access. Open application streams through the existing facade, for example
`FileSystem.File.Open(sourceLocation).OpenRead()`, and pass them to the node. Persisting
blocks alone does not restore the in-memory list of served content: import it again
after a restart (see [Serving existing content](#serving-existing-content)).

Other defaults include 256 distance buckets with eight peers each, three parallel lookup
queries, 64 queried peers per lookup, 32 concurrent incoming handlers, 1,024 swarms with
at most 64 peers each, and 131,072 Merkle leaves of local content in total
(`MaxLocalLeaves`). The configured file limit is at most 1 GiB, and a manifest describes
at most 262,144 blocks; smaller blocks may hit the leaf quota first. All encrypted
envelopes are bounded to 60,000 bytes. The 16 KiB default blocks and 32 KiB maximum
leave room for proofs and nested encryption. UDP datagrams use IP fragmentation for
larger blocks; loss retransmits the complete request. There is no MTU-aware application
fragmentation, congestion control, streaming transport multiplexing or bandwidth
scheduler. Use TCP when datagram fragmentation is unsuitable.

UDP requires a stateless source-address cookie before processing a request. The
fixed 69-byte hello and challenge do not amplify traffic; the cookie binds the
source IP, source port, complete ciphertext and a short server time window.
Requests use bounded retries and the node coalesces duplicate authenticated
request IDs in a bounded two-minute reply cache. This limits reflection and
allocation abuse but does not make a public endpoint immune to traffic floods.

`StartAsync` binds listeners once. Its optional token is a lifetime token.
`StopAsync`, `DisposeAsync` and `Dispose` are idempotent, cancel outgoing socket
work and drain incoming handlers and maintenance. A stopped instance cannot be
restarted. Before a node stops, it tells the peers it recently shared content with, so
that they do not refer others to it; this takes at most one second and no time if there
are none. Cancelling the lifetime token skips it. Use asynchronous disposal in an async
host. Public operations link
explicit cancellation to the node lifetime. Caller streams and a supplied
identity/store remain caller-owned. A custom store or stream that ignores its
cancellation token can delay shutdown.

Download success means every block was verified and written. A failure can
leave partial output and cached blocks; use a staging file through `FileSystem`
and commit it only after the task succeeds, or keep it together with the exported
state to resume. The node performs no atomic file
replacement on behalf of the caller.

## Logging

`DHTNodeOptions.Logger` accepts the standard
`Microsoft.Extensions.Logging.ILogger`; it defaults to `NullLogger.Instance`.
Pass a host-created logger, for example one from
`ILoggerFactory.CreateLogger<MajDHTNode>()`. The host owns the logger and its
providers. Node services emit structured Debug/Information/Warning/Error events
with stable event IDs and a Network context. Cached `LoggerMessage.Define`
delegates avoid formatting and boxing on disabled paths. Logger calls may
originate on background threads. Provider exceptions are isolated from node
cleanup. Diagnostic fields include failure types, without copying private
exception messages, keys, seeds or file paths.

## Memory ownership and allocations

`DHTIdentity(ReadOnlySpan<byte>)`, `DHTIdentity.PublicKey`,
`DHTIdentity.ExportSeed(Span<byte>)`, `DHTManifest.Parse(ReadOnlySpan<byte>)` and
`DHTManifest.Encoded` let synchronous callers avoid copies. `ExportSeed()` and
`ToBytes()` remain explicit convenience methods that return independent arrays.

Async transfers use `ReadOnlyMemory<byte>` because spans cannot outlive an await.
`ReadBlockAsync` returns a verified read-only block whose managed owner remains
alive as long as the result is retained. The default store copies writes once and
returns stable read-only views; eviction does not invalidate existing views.
Callers must treat returned read-only memory as immutable.

The internal `Packet` is a readonly value type that copies memory views. Borrowed
memory keeps its caller-managed lifetime. Opening an envelope decrypts it **in
place**: the received frame is owned exclusively by the receiver, its ciphertext
region becomes the plaintext, the decoded packet borrows that frame, a consumed
envelope cannot be opened again, and a failed authentication zeroes the region.
No plaintext array is allocated per packet. Objects that own mutable state,
pooled buffers, identities or persistent signed metadata remain reference types.

Received frames are **pooled**. The TCP reader and the UDP receive loop hand
every frame to its consumer as an owned view, and the consumer releases the frame
once it has copied or finished reading whatever it keeps: a downloaded block's
frame is released after the store has copied the block and the destination has
received it, a server-side request frame is released after the handler returns
(a handler abandoned by a timeout keeps its frame until it finishes), and
contacts, manifests and introduction tickets parsed from a frame are
copied before the frame goes back to the pool. The public `ReadBlockAsync` copies
a remote block out of its frame before releasing it, so pooled memory never
escapes as a public result.

The library is written for hosts that are sensitive to garbage-collection pauses,
such as Unity gameplay:

- Protocol writers and file-read buffers use cleared pooled arrays; readers slice
  existing memory without per-field arrays. Version labels and identifiers are
  compared as bytes instead of decoded into strings. Ciphertext is written
  directly into the pooled final envelope, the signature is written in place, and
  Merkle trees use one contiguous node buffer. Proof verification uses stack
  storage. Pooled memory never escapes as public async results.
- SHA-256, the prefixed leaf hash and the authenticated cipher are cached per
  thread and reinitialized per use; HKDF-SHA256 runs entirely on the stack and is
  verified against RFC 5869 and the provider's generator; X25519 runs on raw
  scalars with pooled, zeroed secrets; the UDP cookie HMAC is created once per
  transport.
- Verified contacts are cached by the digest of their exact bytes, bounded and
  expiry-checked, so the sender of every request is signature-checked and allocated
  once. The replay cache
  is keyed by inline digests rather than strings.
- The replay cache, route copies, TCP frame prefixes, per-block download state
  and statistics keys avoid per-request strings, lists and parsed addresses.
- Received TCP frames are read into pooled buffers, UDP datagrams land in one
  reusable receive buffer per socket and only frames with a consumer are copied
  into pooled buffers, and every frame is released by its consumer, so the third
  32 KiB copy that each downloaded block used to allocate is gone.

The remaining per-block cost is dominated by two owned 32 KiB copies that the
ownership contracts require (the sealed reply retained by the replay cache and
the default store's copy) and by the provider's Ed25519 and X25519 arithmetic:
on the same host one signature allocates about 1.9 KB, one verification about
6.5 KB and each X25519 operation about 1 KB, so a sealed and opened envelope
costs about 11 KB in the provider and about 1 KB in this library.

Measured warmed managed allocations on the Windows .NET 9 Release test host:

| Workload | Original | Previous pass | Now |
| --- | ---: | ---: | ---: |
| 32 KiB codec round trip | 98,864 B/op | 96 B/op | 96 B/op |
| 32 KiB Merkle leaf | 33,048 B/op | 192 B/op | 56 B/op |
| 128-leaf Merkle tree | 46,120 B/op | 8,576 B/op | 8,440 B/op |
| SHA-256 hexadecimal formatting | 1,376 B/op | 152 B/op | 152 B/op |
| 32 KiB encrypted packet round trip | 700,807 B/op | about 95,000 B/op | about 46,000 B/op |
| 64-byte encrypted packet round trip | — | — | about 13,000 B/op |
| 32 KiB block downloaded end to end over TCP (both nodes) | about 253,000 B/block | about 140,000 B/block | about 106,000 B/block |
| 32 KiB block downloaded end to end over UDP (both nodes) | about 256,000 B/block | about 142,000 B/block | about 108,000 B/block |
| Cached 32 KiB block read | — | 0 B/op | 0 B/op |
| Disabled logger event | — | 0 B/op | 0 B/op |

The current end-to-end values were measured with .NET 11 on macOS (Arm64) instead. The
single-operation rows use `GC.GetAllocatedBytesForCurrentThread`; the
end-to-end rows use `GC.GetTotalAllocatedBytes` around a complete two-node
loopback download of a file the downloader has not seen before, including
request sealing, transport framing, authentication, block verification and
storage on both sides. All warm pools and providers before measuring and exclude
native allocations and network I/O. They are allocation regressions rather than
throughput or cross-runtime claims. In the end-to-end rows, the original column
is the first measurement of that test, the previous pass decrypted in place but
still received every frame into a fresh array, and the current pass releases
pooled frames; its budget of 130,000 B/block fails if the frame copy returns.

## Security scope

- Recipient keys are long-lived, so the protocol **does not** provide full
  forward secrecy; compromising an identity seed exposes historical traffic.
- The implementation has **not** been independently audited.
- Peers see each other's endpoints, and the nodes that introduce them see both. Anyone
  can look up which nodes announced an infohash. This is not anonymous routing.
- Any node can announce any infohash and name any node as a hint. This costs other
  nodes failed requests, but never makes them accept false content. Announcements are
  stored for the address they came from, so they cannot direct a swarm at a third party.
- Only the infohash is authoritative, together with the manifest and Merkle proofs it
  authenticates. Applications must obtain infohashes from a trusted channel, configure
  bootstrap endpoints only from trusted sources and persist identity seeds securely.
- Whether an infohash is still current is for the application to know: the network has
  no notion of newer or withdrawn content.
- A Hello request is signed but not encrypted.
- Referred endpoints are the referrer's claim and are only ever tried, never trusted.
- Sybil identities are made expensive and contained (see
  [Sybil resistance](#sybil-resistance)) but not prevented: an attacker with
  enough CPU and addresses in many networks can still add identities and hide peers of
  a swarm from others. This affects availability, never content integrity.

## Testing and validation

The test project references the real `netstandard2.1` library and runs real
loopback TCP/UDP sockets; see [its README](src/MajDHTNetwork.Tests/README.md) for
the test inventory and selection filters.

```powershell
dotnet test src/MajDHTNetwork.Tests/MajDHTNetwork.Tests.csproj --configuration Release
dotnet test src/MajDHTNetwork.Tests/MajDHTNetwork.Tests.csproj --configuration Release --filter 'Category=Allocation'
```

Coverage includes protocol vectors and malformed input, authenticated envelopes
and impersonation, Merkle geometry and incremental trees, three-node discovery and
downloads, lookups past silent nodes, dual-transport, IPv6 and dual-stack transfers,
endpoint bootstrap, UDP loss/replay, traversal registration, punching and reverse
connections, packet-loss statistics and loss-ranked routes, rarest-first scheduling,
peers that complete each other, false blocks, stalled and resumed downloads, quota and
lifecycle limits, pooled frame release checked by churning the array pool after a
download, and warmed allocation budgets.

.NET Standard is an API target, not evidence of successful Unity, Mono, IL2CPP,
Player, mobile, NAT, WAN or hardware integration. Those hosts and network
conditions need their own tests before deployment.

## Packaging and distribution

The package ID, assembly name and public root namespace are all `MajDHTNetwork`;
the current version is `0.1.0`.

```xml
<PackageReference Include="MajDHTNetwork" Version="0.1.0" />
```

```powershell
dotnet pack MajDHTNetwork.csproj --configuration Release --output artifacts/nuget
```

The package contains the netstandard2.1 DLL, the XML documentation file, `README.md`,
`PROTOCOL.md`, `IMPLEMENTING.md` and `LICENSE`; test sources are excluded. Upload the
`.nupkg` to the chosen feed using that feed's normal release process.

`Publish.ps1` automates the full release flow: locked restore, Release build, the
regression and allocation tests, the NuGet and symbol packages, a loose-DLL ZIP
with runtime dependencies and third-party license notices, and validation of
isolated NuGet and direct-DLL consumers. It produces:

- `artifacts/nuget/MajDHTNetwork.<version>.nupkg`
- `artifacts/nuget/MajDHTNetwork.<version>.snupkg`
- `artifacts/MajDHTNetwork.<version>.dll.zip`
- `artifacts/dll/<version>/`, the uncompressed DLL distribution

For direct DLL consumers, deploy the dependency DLLs included in the ZIP as well
as `MajDHTNetwork.dll`; target frameworks with equivalent built-in assemblies may
resolve those dependencies from their framework. The binary-consumer regression
checks this form of integration on .NET 11.

`Publish.ps1` and `ValidatePackage.ps1` resolve the test project, the runtime
license and the repository root relative to the upstream repository layout
(`Tools/CSharp/MajDHTNetwork` and `Tools/Tests/MajDHTNetwork.Tests`). When running
from a relocated copy, use the `dotnet` commands above or adjust those paths.

## License

MIT. See [LICENSE](LICENSE).

## Protocol

- [PROTOCOL.md](PROTOCOL.md) — MajDHT v2 wire protocol, English.
- [PROTOCOL.zh-CN.md](PROTOCOL.zh-CN.md) — MajDHT v2 线协议，中文。
