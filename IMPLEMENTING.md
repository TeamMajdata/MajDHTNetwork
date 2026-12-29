# Implementing a MajDHT node

**English** | [简体中文](IMPLEMENTING.zh-CN.md)

This guide explains how the MajDHT v2 protocol behaves, what the library's
public API consists of, and how to build a node of your own: either by
extending the reference `MajDHTNode` through its constructor, or by writing an
independent participant on top of the public protocol types. The exact byte
layouts are specified in [PROTOCOL.md](PROTOCOL.md); the reference node's
application API is described in [README.md](README.md).

## Contents

- [What the public API is](#what-the-public-api-is)
- [Protocol model](#protocol-model)
- [Protocol flows](#protocol-flows)
- [The protocol API in detail](#the-protocol-api-in-detail)
- [Customizing MajDHTNode](#customizing-majdhtnode)
- [Writing an independent node](#writing-an-independent-node)
- [Compatibility checklist](#compatibility-checklist)

## What the public API is

The assembly exposes two layers. Everything that is `public` is supported for
use by applications; everything `internal` is an implementation detail that can
change without notice.

| Layer | Namespace | Purpose |
| --- | --- | --- |
| Application API | `MajDHTNetwork` | Running the reference node: `MajDHTNode`, `DHTNodeOptions`, the value types `DHTIdentity`, `DHTContact`, `DHTPeer`, `DHTEndpoint`, `DHTTraversalNode`, `DHTManifest`, `DHTDownload`, and the extension contracts `IDHTContentStore`, `IDHTContentFallback`, `IDHTRoutingTable`, `IDHTRouteSelector` with their default implementations. |
| Protocol API | `MajDHTNetwork.Protocol`, `MajDHTNetwork.Transport` | Speaking the protocol without `MajDHTNode`: the `Wire` codec, the `Packet` envelope, one codec class per operation, the `MerkleTree`, the identity work, address-scope rules, pooled frame ownership and the `SocketTransport`. The protocol-level members of `DHTContact`, `DHTPeer`, `DHTEndpoint`, `DHTManifest`, `DHTIdentity` and `DHTNodeOptions` (creating and parsing signed contacts and manifests, encoding peers with their observed endpoints, signing, the node digest, the agreement public key, `Snapshot`) belong to this layer too. |

The protocol API is the same code the reference node runs. `MajDHTNode` has no
private encoder of its own: every request it sends and every response it writes
goes through the public codecs, so a node built on them produces and accepts
exactly the bytes the reference node does.

Three things stay internal on purpose:

- **Secrets.** The X25519 agreement scalar of an identity and the raw signing
  helpers that take provider key objects. A custom node never needs them:
  `Packet.Seal`/`Packet.Open` and `DHTIdentity.Sign`/`SignTo` cover signing and
  encryption.
- **Transport internals.** The UDP cookie exchange, pending-exchange tables and
  TCP session cache live inside `SocketTransport`. Reusing the transport means
  these behave identically in every node; a transport of your own must follow
  the TCP and UDP sections of the protocol document instead.
- **Verification caches.** The cache that makes repeated contacts cheap to verify is
  reachable through `DHTContact.Parse`, not as a type.

Node *policies* are not part of the protocol API. Identity-work thresholds, the
replay cache, routing admission, swarm quotas, per-network limits, timeouts
and the Sybil mitigations are decisions a node makes; the codecs only validate
the structure of a message. A custom node applies its own policies, and the
[compatibility checklist](#compatibility-checklist) lists the ones it must not
skip.

## Protocol model

### Participants

All participants are equal. Each has one identity and answers every operation: it is
part of the index (`Find`, `Announce`), serves the content it has (`Have`, `Block`) and
introduces other nodes to each other (`Traversal`). Nothing in a contact says what its
owner can do or whether it can be reached.

A node that does not want to serve an operation rejects it with status 1; a requester
treats a rejection as a peer failure and moves on. No node relays traffic: two peers
that can neither dial nor punch each other, in either direction, cannot communicate.
"Traversal node" below names whichever node currently introduces two others.

### Objects

| Object | Type | What it is |
| --- | --- | --- |
| Identity | `DHTIdentity` | A 32-byte Ed25519 seed. The node ID is the SHA-256 of the signing public key; the X25519 agreement key is derived from the seed. The identity work is the number of leading zero bits of an Argon2id hash of the node digest, so it is a property of the key and costs one puzzle evaluation per candidate key. |
| Contact | `DHTContact` | A self-signed advertisement: signing key, agreement key, a strictly increasing sequence, an expiry and up to three hints (`DHTTraversalNode`), each naming a Traversal node the owner holds a live session with by its node ID and up to two endpoints. It never names the owner's own endpoints. Receivers keep the highest sequence. |
| Peer | `DHTPeer` | A contact paired with the endpoints at which this node, or the node that referred it, observed it: up to four addresses with their TCP and UDP ports. A node's endpoint is whatever its counterpart observed from actual packets; `DHTEndpoint.Observed` builds one from a socket source. |
| Manifest | `DHTManifest` | Describes immutable content: length, block size and domain-separated Merkle root. It is neither signed nor does it expire. |
| Infohash | `string` | The SHA-256 of the manifest's encoding in 64 lowercase hexadecimal characters. It is the only name of the content and its routing ID, and it authenticates the manifest and with it every block. |
| Block | bytes + `MerkleTree` proof | Files are split into `blockSize` blocks, the last one possibly shorter. Leaves are `SHA256(0x00 ‖ block)`, parents `SHA256(0x01 ‖ left ‖ right)`, odd levels duplicate the last node. A block is accepted only with a proof that reaches the manifest's root at the requested position and length. |
| Swarm | `FindResponse.Peers` | The peers that announced an infohash within the last hour. |

### Messages

Every request and every response is one `Packet`, sealed into an envelope:

1. The header names the version label, the operation byte (bit 7 set for
   responses), the recipient node ID, a fresh ephemeral X25519 public key and a
   12-byte nonce.
2. The plaintext holds the sender's signed contact, a random 16-byte request
   ID, the issue time (±120 s tolerance) and the operation body.
3. The sender signs header and plaintext with Ed25519; the plaintext and
   signature are encrypted with ChaCha20-Poly1305 under a key derived by
   HKDF-SHA256 from the X25519 agreement with the recipient's contact key, with
   the header as additional authenticated data.

`Packet.Seal` produces that envelope; `Packet.Open` authenticates and decrypts
it in place and returns the verified sender contact, request ID, kind and body.
A `Hello` request is the single exception: the sender does not know the
recipient yet, so `Packet.SealHello` sends the signed plaintext with a zero
recipient and key, and the responder seals its answer normally.

A response body always starts with a status byte: `0` followed by the
operation's result, or `1` with an empty result for a generic rejection. The
`ResponseStatus` class writes and reads this wrapper. Requests never carry it.

Envelopes are at most 60,000 bytes. Over TCP each envelope is prefixed by its
32-bit length on a connection that carries requests and responses in both
directions. Over UDP a stateless cookie handshake precedes every request so
that a spoofed source cannot trigger a large response. `SocketTransport`
implements both, including retries and response correlation.

## Protocol flows

The following describes what the reference node does in each situation. A
custom node interoperates as long as it sends and accepts the same operations;
how much of each flow it implements depends on what it is for.

### Joining

1. The joining node sends `Hello` to a configured endpoint (preferred transport
   first, then the other). The responder answers with its signed contact in the
   envelope; the body is empty.
2. The responder answered at that endpoint, so it enters the routing table at
   the endpoint the joiner observed. If NAT traversal is enabled, the joiner registers
   with it (see [traversal](#traversal)).
3. The joiner looks up its own node ID (`Find` mode `Nodes`) to fill its
   buckets with close contacts, and keeps retrying bootstrap endpoints during
   maintenance while its routing table is empty.

An endpoint does not identify a node: whoever answers becomes the first
contact, so bootstrap endpoints must come from a trusted source.

### Lookups

A lookup takes a node or routing ID (`Nodes`) or an infohash (`Peers`):

1. Start from the `k` routed contacts nearest to the target, split round robin
   into `DisjointLookupPaths` paths that never query the same node.
2. Each path keeps `alpha` `Find` queries to its nearest unqueried contacts in flight,
   sends the next one as soon as one is answered, and merges referrals that are closer.
3. A node that is silent for one second no longer counts as in flight: the path sends
   another query and tries the other transport of the silent node in parallel. A late
   answer still counts. After `RequestTimeout` for all transports together the node has
   failed.
4. A path stops when its nearest contacts have answered, failed or fallen silent, or
   when its share of `MaxLookupQueries` is spent.
5. Every returned contact is verified independently; contacts whose identity work is too
   low, that are expired, or that are the node itself are discarded.
6. The paths are merged: the nearest nodes that answered and the union of the peers.

Lookups never punch holes: nodes behind NAT appear in routing tables, and the rules
above keep them from delaying anything.

The server side of `Find` returns the routed contacts nearest to the target and, in mode
`Peers`, up to 16 random peers of the swarm. Each list also has a byte budget of 26,000
bytes so the response stays inside the envelope limit; every entry carries the
responder's own observed endpoints for that peer. A responder that serves the content
lists itself first, without endpoints, because the requester already knows where it
answered.

### Publishing

1. Read the stream in `blockSize` blocks; for each block compute the leaf
   (`MerkleTree.AppendLeaf`) and store the block under its leaf hash in the
   content store.
2. Build the `MerkleTree` and the `DHTManifest` from length, block size and root. Its
   `InfoHash` is what downloaders need, through a channel they trust.
3. Find the nodes nearest to the infohash (`Find` mode `Nodes`) and send `Announce` to
   them.
4. Repeat the announcement every `RepublishInterval`. Other nodes forget it after an
   hour, and a repetition also reaches nodes that joined near the infohash since.
5. A publisher that persists each file's manifest and leaves next to a persistent content
   store resumes after a restart without reading the file: `PublishAsync(manifest,
   leaves)`.

The server side of `Announce` records the authenticated sender at the observed source
of the request, for one hour. It limits infohashes to `MaxSwarms`, peers per infohash to
64, and those from one globally routed IPv4 /24 or IPv6 /32 to three. It rejects an
announcement it has no room for. A token as in BitTorrent is not needed, because the TCP
handshake or UDP cookie already proved the source address.

### Downloading

1. Look up the swarm (`Find` mode `Peers`) and send `Have` to several peers at once, in
   mode `BlocksAndPeers` if you go on to download the content.
   The first manifest that matches the infohash (`HaveMessage.ReadResponse` checks this)
   describes the content; the bitfields tell which peer has which block.
   If the application knows endpoints of such peers, send `Hello` there at the same time,
   and `Have` to whoever answers. Repeat this while they do not take part: without a DHT
   nobody else brings a restarted peer back.
2. Announce this node to the swarm right away, and answer `Have` and `Block` for the
   content from now on with the blocks verified so far.
3. Request blocks with `Block` (infohash + index) from several peers at once, bounded by
   `MaxConcurrentBlockRequests` in total and `MaxBlockRequestsPerPeer` per peer. Take the
   block that the fewest peers have, at random among equals, from the peer with the lowest
   packet loss, fewest requests in flight and fewest failures.
4. Verify every block against the manifest with `BlockMessage.ReadResponse` (exact
   length, position, proof depth and root), write it to its place, store it and keep its
   proof (`MerkleTree.Add`), so it can be served to others.
5. Once every available block is requested, request the remaining ones from a second peer
   as well. Discard the slower answer; after a cancelled request, its TCP session
   has to wait for the late answer before it can carry the next one.
6. Repeat `Have` to incomplete peers every `HaveRefreshInterval` and the lookup every
   `PeerRefreshInterval`. A peer that asks for the blocks of the same content is a
   candidate too.
7. At first and every `PeerRefreshInterval`, ask each peer in mode `BlocksAndPeers`, also
   one that has every block. Treat the peers it names as untrusted candidates of this
   download: check their identity work, leave room for the peers of lookups, bound the
   questions to those that never answered and do not accept one again that failed. Use
   the departed peers only to forget such a candidate, and only once everybody who named
   it lists it; never drop a peer that answered you because of this list.
8. Ignore a peer that sent a false block, drop one that refused three blocks or that
   cannot be reached, and fail once no block arrived for `DownloadStallTimeout`.

When you withdraw content, give up a download or stop, send `Leave` once to the peers you
exchanged a `Have` with during the last five minutes. Do not punch for it and do not wait
long. A download that goes on after its content was withdrawn asks in mode `Blocks`, or
the peers would start to name you again. The server side forgets the sender, and nobody
else, under the given infohashes, and drops it from a running download.

`StartDownload` additionally exports a state: the manifest, a bitfield of the blocks
written to the destination, the Merkle nodes that authenticate them and the endpoints of
the peers that answered last, which it contacts again when it resumes. This is a local
format of the reference node, not part of the protocol.

The server side of `Block` re-verifies the stored bytes against the Merkle leaf before
serving them, and writes the block followed by its proof. A block that the store lost is
cleared from the bitfield.

### Traversal

A Traversal node coordinates direct connections and never carries the traffic of
its registrants. Every node does this for others.

1. **Registration.** A client sends `Traversal` action `Register` to another node over
   each transport it listens on, from its listening port. That node records the observed
   source endpoint for that transport and returns a queued introduction if one is
   pending. Clients refresh every `NatPollInterval` within a `NatRegistrationLifetime`
   lease. The reference node registers with its bootstrap nodes and, while fewer than two
   sessions are live, with random routed nodes that answered it directly before. It names
   live ones as hints in its contact.
2. **Introduction.** A requester sends action `Introduce` with the target's node
   ID. The Traversal node requires live registrations of both on that transport,
   creates a random 16-byte ticket with a short expiry, queues the requester's
   introduction for the target and returns the target's introduction (contact,
   observed endpoint, ticket, expiry) to the requester. The requester registers
   right before it asks, so it can use any node the target hints without keeping a
   session with it. A hint contains only a node ID and endpoints, so it first sends
   `Hello` there and checks that the answering node has the hinted ID.
3. **Punching.** Both peers send `Punch`, whose body is the raw ticket, directly
   to each other's observed endpoint from their listening ports, retrying within
   the ticket lifetime. A receiver accepts a probe only for an active ticket
   whose peer identity, transport and exact source endpoint match, then caches
   the direct route. While the route lives, each peer sends a `Ping` over it
   whenever it has been idle for about `NatKeepAliveInterval`, so the NAT
   mappings and the TCP session stay open, and drops it after two consecutive
   keepalive failures that reached the network.
4. **Reverse connection.** A target with an endpoint-dependent mapping sends its
   `Punch` from a port the Traversal node never saw. A receiver tolerates another
   source port, but not another address, when the ticket, identity and transport match.
   It answers with success, cancels its outstanding probe and sends its own `Punch` with
   the same ticket to that source, on the accepted session for TCP. Cache the route only
   after that probe was answered by the introduced identity; never cache the source of
   the inbound probe itself.
5. **Fallback.** If punching fails, or the request over the punched path fails,
   the requester tries the other transport and then the next Traversal node: first those
   the target hints, then those it is registered with itself. When none opens a usable
   path, a download drops this peer until it is found again.

### Maintenance

Every `MaintenanceInterval` the reference node re-signs its contact before the one-day
lease ends (and immediately when its hints change), prunes lapsed announcements, retries
bootstrap endpoints while the table is empty, looks up its own node ID, replaces lapsed
Traversal sessions and starts reannouncing the content that was last announced at least
`RepublishInterval` ago. The reannouncements run apart from the loop and yield to
publications in progress until the last announcement is 45 minutes old, well inside the
hour for which other nodes remember it.

Each pass also looks up a random identifier in up to eight distance buckets that had no
lookup for `BucketRefreshInterval`, from the farthest bucket down to that of the k-th
nearest known node. Without it an idle node knows its neighborhood only and starts every
distant lookup from a few old contacts. These lookups run apart from the loop as well.

## The protocol API in detail

### `Wire`: canonical encoding

A `Wire` created without arguments is a writer over a pooled buffer; a `Wire`
over `ReadOnlyMemory<byte>` is a zero-copy reader. Integers are signed 64-bit
big-endian; byte arrays and strings are length-prefixed; strings are strict
UTF-8. Readers take a limit on every variable-length value and throw
`InvalidDataException` on truncated, oversized or negative lengths; `End()`
rejects trailing bytes and every complete-body codec calls it. `WrittenMemory`
and `Bytes(limit)` return borrowed views: a writer's view is valid until the
writer grows or is disposed, a reader's view as long as the input memory lives.
Dispose writers; they return and clear their pooled storage.

### `Packet`: envelopes

`new Packet(sender, requestId, kind, body)` borrows its arguments, so keep them
alive until `Seal` returns the owned envelope bytes. `Packet.Open(identity,
envelope)` decrypts the ciphertext *in place*: the envelope must be exclusively
owned, cannot be opened twice, and the returned `Sender`, `RequestId` and `Body`
borrow it. A failed authentication zeroes the ciphertext region before throwing
`CryptographicException`.

### Operation codecs

| Class | Request | Successful result |
| --- | --- | --- |
| `Ping`, `Hello` (no class) | empty body; read with `reader.End()` | empty; the response envelope carries the contact |
| `FindMessage` | `FindMode` + target digest (`FindRequest`) | nearest nodes and swarm peers, two `PeerList`s (`FindResponse`); every peer carries the responder's observed endpoints |
| `AnnounceMessage` | infohash | empty |
| `HaveMessage` | `HaveMode` + infohash (`HaveRequest`) | manifest + `Bitfield` + `SwarmChanges` (`HaveResponse`): a `PeerList` of other swarm peers and the node IDs of departed ones, `SwarmChanges.None` in mode `Blocks`; `ReadResponse(reader, infoHash)` returns them only if the manifest has that infohash |
| `LeaveMessage` | 1 to 256 infohashes | empty |
| `BlockMessage` | infohash + index (`BlockRequest`) | raw block + proof (`BlockResponse`); `ReadResponse(reader, manifest, index)` returns them only after verifying the block |
| `TraversalMessage` | `ReadAction` then the `Register` or `Introduce` reader | an optional or a definite `TraversalIntroduction` |
| `PunchMessage` | the raw 16-byte ticket | empty |

Writers append to a `Wire` you supply, so one request body or one result can be
assembled in a single pooled buffer and wrapped with `ResponseStatus.WriteSuccess`
or `WriteRejection`. Readers consume a `Wire` positioned at the body (or, for
`TraversalMessage`, just after the action byte) and return small structs whose
`ReadOnlyMemory<byte>` fields borrow the body. Anything retained beyond the
handler, such as a ticket for a background job, must be copied with `ToArray()`.

### Content integrity

`MerkleTree.AppendLeaf(writer, block)` appends a leaf to a contiguous leaf
buffer and returns the leaf hash used as the content-store key;
`new MerkleTree(leaves)` builds the tree; `Root` is the manifest's Merkle root;
`WriteProof(writer, index)` writes a proof into a result; `MerkleTree.Verify`
checks a block against a manifest, position and proof; `VerifyLocal` re-checks a
stored block against an already built tree before serving it.

`new MerkleTree(manifest)` creates a tree that knows only the root. `Add(manifest, index,
block, proof)` verifies a block and keeps the digests of its proof, after which
`WriteProof` works for that block, although others are missing. Where the last node of an
odd level is its own sibling, `Verify` and `Add` reject a proof that contains any other
digest there: such a block could not be proven to others.

The contiguous leaf buffer is also what `PublishAsync` accepts in place of a stream, so an
application can persist it and re-register content without reading it. A `Bitfield` counts
its blocks, rejects encodings of a wrong length or with unused bits set, and `Overlaps`
tells whether two of them share a block.

### Identities, contacts and manifests

`DHTIdentity.Create(workBits)` searches seeds until the identity work is reached;
persist `ExportSeed()` and restore with `new DHTIdentity(seed)`.
`DHTContact.Create(identity, hints, lifetime)` signs a contact with the next sequence;
the shorter overload uses a one-day lease and no hints by default. `DHTContact.Parse`
verifies received contacts and reuses cached verifications. A contact never carries its
owner's endpoints: `DHTPeer.Observed(contact, transport, source)` pairs a sender with
the socket source its request came from, `new DHTPeer(contact, endpoints)` pairs it with
endpoints learned elsewhere, and `DHTPeer.Write`/`Read` encode a peer for referrals as
the contact followed by its observed endpoints. A hint is a `DHTTraversalNode`, a node
ID with endpoints; `FromPeer` derives it from a peer. `new DHTManifest(length,
blockSize, root)` describes content, `Encoded` or `ToBytes()` exports it and
`DHTManifest.Parse` reads it. `IdentityWork` on contacts evaluates the puzzle with a
process-wide cache and a budget of 128 unknown identities per second (`IdentityPuzzle`).

### Transport

`new SocketTransport(options, handler)` validates and copies the options and
creates an unbound transport. `Bind()` opens the TCP and UDP listeners that the
options enable on each listen address; `TcpPort`/`UdpPort` report the bound
ports so the local contact can be signed; `Run()` starts accepting. The
`DHTEnvelopeHandler` receives each envelope with its transport and observed
source and returns the sealed response; a faulted handler drops the request.
`ExchangeAtAsync(transport, endpoint, envelope, token)` sends one envelope to a
pinned endpoint and returns the response frame as an `OwnedMemory` that the
caller disposes after copying what it keeps; it applies the request timeout,
UDP retries and the cookie handshake. `PunchAsync` is the same exchange from the
listening port with short retries for simultaneous open. `TransmissionCounter`
optionally counts sent and unanswered transmissions for loss statistics.
`Stop()` cancels everything and `DisposeAsync()` drains it.

### Helpers

`NetworkScope` classifies addresses (loopback, link-local, private, global),
computes the IPv4 /24 or IPv6 /32 network key used by every per-network quota
and copies addresses defensively. `XorDistanceComparer` orders peers by XOR
distance to a target. `ProtocolTags` holds the canonical ASCII labels.
`OwnedMemory`, `OwnedPacket` and `PooledBuffer` express who releases a pooled
frame. `KademliaDHTRoutingTable`, `DefaultDHTRouteSelector` and
`MemoryDHTContentStore` are ordinary public classes and can be reused by a
custom node as well.

## Customizing MajDHTNode

If what you need is the reference behavior with different resources or
decisions, extend `MajDHTNode` through its constructor instead of replacing it:

| Extension point | Customizes | Notes |
| --- | --- | --- |
| `DHTNodeOptions` | Listeners, bootstrap endpoints, limits, timeouts, identity work, lookup shape, logger | Validated and copied once at construction; see the defaults table in the README. |
| `DHTIdentity` | The node ID | Create once with `DHTIdentity.Create`, persist the seed, restore on start. |
| `IDHTContentStore` | Where blocks live | Keyed by Merkle leaf hash; must be thread-safe, honour cancellation and copy retained input. The node re-verifies every read. |
| `IDHTContentFallback` | Content that is fetched only when a peer asks for it | Any node can ask for any infohash, so decline unknown ones cheaply before doing any work. |
| `IDHTRoutingTable` | Which authenticated contacts are kept as hops, at which observed endpoints, and which are returned as nearest | The node calls `Initialize` once, passes only authenticated contacts to `Observe` with the endpoint it exchanged a packet with, reports nodes that do not answer to `ReportFailure`, and discards unusable results of `Closest`. |
| `IDHTRouteSelector` | The order of direct attempts and of the Traversal nodes to punch through for a destination | Receives a `DHTRouteContext` with transports and loss statistics, and the Traversal nodes this node is registered with; may be shared between nodes. |
| `ILogger` | Diagnostics | Structured, with exception types but never message text, keys or addresses of users. |

Everything that the protocol requires of a node (authentication, verification,
replay protection, quotas) stays in `MajDHTNode` with these extensions, which
is the safest way to run a compatible node. Write an independent node when you
need different policies, another transport or another
runtime.

## Writing an independent node

The test project's `MinimalProtocolNode` (`src/MajDHTNetwork.Tests/src/`) is a
complete, compilable example of this section: it serves one file, indexes
announcements, downloads from reference nodes and is discovered and downloaded
from by them, using only public types.

### 1. Identity, options and transport

```csharp
var identity = DHTIdentity.Create(options.IdentityWorkBits);   // persist ExportSeed()
var transport = new SocketTransport(options, HandleAsync);
transport.Bind();
var self = DHTContact.Create(identity, Array.Empty<DHTTraversalNode>(), TimeSpan.FromDays(1));
transport.Run();
```

The contact names no endpoint of your own: the nodes you talk to observe where
your packets come from, and you send from the listening ports so that what they
observe is reachable. Name the Traversal nodes you hold sessions with as hints. Re-sign
the contact before `ExpiresAt` and whenever the hints change; `DHTContact.Create` issues
the strictly increasing sequence for you.

### 2. The request handler

```csharp
private Task<ReadOnlyMemory<byte>> HandleAsync(ReadOnlyMemory<byte> envelope, DHTTransport transport, IPEndPoint source,
    CancellationToken cancellationToken)
{
    var packet = Packet.Open(_identity, envelope);                      // authenticates sender, decrypts in place
    if (packet.Kind >= 128 || packet.Sender.NodeId == _identity.NodeId || packet.Sender.IdentityWork < _workBits)
    {
        throw new InvalidDataException("Unexpected response, self request or insufficient identity work.");
    }
    // Recommended: coalesce duplicate (sender, request ID) pairs for two minutes and reject reuse with a different body.
    using var body = new Wire();
    using var result = new Wire();
    try
    {
        using var request = new Wire(packet.Body);
        switch ((Operation)packet.Kind)
        {
            case Operation.Ping:
            case Operation.Hello:
                request.End();
                break;
            case Operation.Find:
                AnswerFind(FindMessage.ReadRequest(request), packet.Sender, result);
                break;
            case Operation.Announce:
                Index(AnnounceMessage.ReadRequest(request), DHTPeer.Observed(packet.Sender, transport, source));
                break;
            case Operation.Leave:
                foreach (var infoHash in LeaveMessage.ReadRequest(request))
                {
                    Forget(infoHash, packet.Sender.NodeId);       // from the index, the recent peers and downloads
                }
                break;
            case Operation.Have:
            {
                var have = HaveMessage.ReadRequest(request);
                var content = LocalContent(have.InfoHash);   // throws IOException when unknown
                // Naming nobody is always allowed; see the state to keep for whom to name.
                HaveMessage.WriteResponse(result, content.Manifest, content.Blocks, SwarmChanges.None);
                break;
            }
            case Operation.Block:
            {
                var block = BlockMessage.ReadRequest(request);
                var content = LocalContent(block.InfoHash);
                BlockMessage.WriteResponse(result, content.Read(block.Index), content.Tree, block.Index);
                break;
            }
            default:
                throw new IOException("Unsupported operation.");       // Traversal and Punch help peers behind NAT
        }
        ResponseStatus.WriteSuccess(body, result.WrittenSpan);
    }
    catch (Exception exception) when (exception is IOException || exception is InvalidDataException)
    {
        ResponseStatus.WriteRejection(body);                             // never leak why
    }
    var reply = new Packet(_self, packet.RequestId, (byte)(packet.Kind | 128), body.WrittenMemory);
    return Task.FromResult<ReadOnlyMemory<byte>>(reply.Seal(_identity, packet.Sender));
}
```

Rules the handler must respect:

- The envelope frame belongs to the transport and is released when the returned
  task completes. Copy anything you keep (contacts and manifests returned by the
  codecs are already owned objects; raw byte views are not).
- Reject responses (bit 7), requests from your own identity and senders below
  your identity-work threshold before doing any work.
- Echo the request ID and set the response bit; seal to `packet.Sender`, the
  authenticated contact, never to an address.
- A rejection is status 1 with an empty result. Log the failure type for your
  own diagnostics, but do not put details on the wire.
- `Find` answers must come from the routing table and index, each peer with the
  endpoints you observed for it; `Announce` must record the authenticated sender at
  the source its request came from; `Have` and `Block` must cover only blocks you can
  serve, and `Block` must re-verify stored bytes.

### 3. Sending requests

```csharp
private async Task<byte[]> RequestAsync(DHTPeer peer, DHTTransport transport, IPEndPoint endpoint, Operation operation,
    ReadOnlyMemory<byte> body, CancellationToken cancellationToken)
{
    var request = new Packet(_self, Crypto.Random(Packet.RequestIdLength), (byte)operation, body);
    using var encoded = await _transport.ExchangeAtAsync(transport, endpoint, request.Seal(_identity, peer), cancellationToken);
    var response = Packet.Open(_identity, encoded.Bytes);
    if (response.Sender.NodeId != peer.NodeId || response.Kind != (request.Kind | 128)
        || !CryptographicOperations.FixedTimeEquals(response.RequestId.Span, request.RequestId.Span)
        || response.Sender.IdentityWork < _workBits)
    {
        throw new CryptographicException("Response sender, operation or correlation mismatch.");
    }
    Observe(DHTPeer.Observed(response.Sender, transport, endpoint));      // the peer answered at this endpoint
    return ResponseStatus.ReadResult(response.Body).ToArray();           // copy before the frame is released
}
```

Dial a peer's observed endpoints, most recently observed first, each with the
preferred and then the other transport, and treat `IOException`,
`InvalidDataException`, `CryptographicException`, `ArgumentException` and
`SocketException` as "try the next route". `ResponseStatus.ReadResult` throws
`RequestRejectedException`, an `IOException`, when the peer answered but refused; another
route to the same peer does not help then. When all direct routes fail, register with one
of the destination's hinted Traversal nodes, ask it to introduce the destination, punch,
and send the already sealed envelope again over the punched path. To be reachable that way
yourself, keep a registration refreshed with one or two nodes, name them in your hints and
answer the introductions you poll. A `Hello` is sent with `SealHello` and its sender is
unknown beforehand, so verify only kind and request ID and then adopt the sender as the
contact observed at that endpoint; for a hint, check its node ID too.

### 4. State to keep

| State | Why | Reusable types |
| --- | --- | --- |
| Routing table | `Find` answers and lookup seeds; admit a contact only at an endpoint you observed yourself, the one that answered you or the source of its request once it answered a Ping there; keep at most two contacts per global network in a bucket and ten in total; keep some verified contacts that found their bucket full to replace failing ones | `KademliaDHTRoutingTable`, `XorDistanceComparer`, `NetworkScope` |
| Swarm index | Serve `Find` mode `Peers`; forget announcements after an hour; at most 64 peers per infohash, three per global network; limit the infohashes | `NetworkScope.NetworkKey`, `IsDiversityLimited`, `Crypto.Shuffle` |
| Recent swarm peers (optional) | Name peers in answers to `Have` mode `BlocksAndPeers`: only those that asked you in this mode or answered your `Have` within five minutes, at the endpoint you observed, without the requester and contacts about to expire; same quotas as the swarm index, but kept apart from it. For five minutes, remember those of them that sent `Leave` or failed your download as departed, until they exchange a `Have` with you again | `SwarmChanges`, `PeerList`, `DHTPeer.Observed` |
| Local content | Serve `Have` and `Block`; verify before serving | `DHTManifest`, `Bitfield`, `MerkleTree`, `IDHTContentStore`, `MemoryDHTContentStore` |
| Replay cache | Coalesce retransmissions, reject reused request IDs with different content for two minutes | hash of `packet.Body` with `Crypto.Hash` |
| Traversal state (optional) | Registrations with observed endpoints per transport, introduction queues, tickets | `TraversalMessage`, `TraversalIntroduction` |

### 5. Testing against the reference node

Start a `MajDHTNode` with `BootstrapEndpoints` pointing at your node and check
that `BootstrapAsync` returns 1, that `KnownPeers` contains your node, that
`FindPeersAsync` and `GetManifestAsync` see your content and that `DownloadAsync`
succeeds; then do the reverse through your client code. `CustomNodeTests` in
the test project does exactly this for `MinimalProtocolNode`. Set
`IdentityWorkBits` identically on both sides; the test project sets the
default to 0, production networks use 12.

## Compatibility checklist

A node is compatible with MajDHT v2 reference nodes when it:

- speaks only through `Packet` envelopes with the canonical codecs, keeps
  envelopes within 60,000 bytes and tolerates ±120 s of clock skew;
- answers `Ping`, `Hello`, `Find` and `Announce`, rejects everything it does not
  implement with status 1, and never answers a request with a different request
  ID or operation;
- requires the network's identity work on senders, responders and referrals,
  rejects its own identity and responses arriving as requests;
- verifies every contact, manifest and block it accepts, and accepts content only for
  an infohash it obtained from a trusted channel;
- records swarm peers from the authenticated sender of `Announce` only, at the observed
  source, forgets them after an hour and bounds the index with quotas; peers known from
  `Have` never enter this index or the routing table on hearsay;
- repeats its own announcements more often than once an hour;
- on `Leave`, forgets the authenticated sender under the given infohashes; a node that
  rejects the operation keeps naming peers that are gone, but stays compatible;
- offers only blocks it can serve, and proves an unpaired last node of a Merkle level with
  that node itself;
- never announces its own endpoints, admits routing contacts only at endpoints it
  observed itself, refers peers with the endpoints it observed, and limits contacts per
  global network;
- re-signs its contact before expiry with increasing sequences, and hints only Traversal
  nodes it holds live sessions with;
- bounds registrations, introduction queues and tickets if it introduces others.
