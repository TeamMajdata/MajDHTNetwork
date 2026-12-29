# MajDHT v2 wire protocol

**English** | [简体中文](PROTOCOL.zh-CN.md)

All integers below, except TCP's frame prefix and explicitly stated single
bytes, are **signed 64-bit big-endian**. Every byte array/string is prefixed by
its 64-bit byte length. Strings use strict UTF-8; reject truncated, oversized,
negative-length, noncanonical and trailing values before allocating. Times
are Unix seconds. Identifiers are 64 lowercase hexadecimal characters. There
is no implicit string normalization. Maximum encrypted envelope: 60,000 bytes.
The reference implementation rejects unsupported version strings.

A **digest** below is a byte array of exactly 32 bytes that stands for such an
identifier. The design follows the BitTorrent DHT (BEP 5), its peer protocol
(BEP 3) and its hole punching (BEP 55): every node has the same abilities, and
content is found by its infohash alone. The messages are not compatible with
BitTorrent, nor with MajDHT v1.

The library exposes this protocol as a public API: the envelope, the operation
codecs, the Merkle tree, the identity work and the socket transport live in the
`MajDHTNetwork.Protocol` and `MajDHTNetwork.Transport` namespaces, so an
independent node implementation can reuse the reference encoders instead of
re-implementing this document. See "Implementing a node with the protocol API"
in [README.md](README.md).

## Identity and contacts

Generate a 32-byte random Ed25519 seed. Node ID is lowercase SHA-256 of its
32-byte signing public key. Derive the separate X25519 private seed using
SHA-256 of the canonical sequence `string("MajDHT/1/identity-agreement"),
bytes(identitySeed)`. X25519 performs its standard scalar clamping.

A signed contact is `bytes(payload), bytes(ed25519Signature(payload))`.
Payload fields, in order:

| Field | Type |
| --- | --- |
| Domain | string `MajDHT/2/contact` |
| Signing key | bytes, exactly 32 |
| Agreement key | bytes, exactly 32 |
| Sequence | integer, the owner's issue time in Unix **milliseconds**, strictly increasing per identity |
| Expiry | Unix seconds, future and at most two days ahead at validation |
| Hint count | integer 0..3, followed by that many hints |

A contact states neither what its owner can do nor whether it can be reached:
every node looks up, stores announcements, serves content and introduces other
nodes to each other, and a node that cannot be reached is noticed because it
does not answer.

A contact never carries the owner's own endpoints. **Peers do not announce
where they listen; the endpoint of a peer is whatever the node that exchanges
packets with it observes.** A node learns a peer's endpoint as the socket
source of an authenticated request it received from that peer, or as the
destination that answered one of its own requests. When a node refers a peer to
another node, in a Find response, it sends the contact together
with the endpoints it observed, as a **peer**:

```
bytes(contact), integer(endpointCount 0..4), endpointCount × (string(address), integer(tcpPort), integer(udpPort))
```

Each address is a canonical unicast IP string of at most 96 UTF-8 bytes; the
ports are 0..65535 with zero meaning that the peer was not observed over that
transport at that address; at least one port is nonzero and an address appears
at most once. Wildcards, multicast and IPv4 broadcast are rejected. Referred
endpoints are the referrer's claim: a receiver only tries them, and admits the
peer into its routing table only once it observed the peer itself.

The identity work of a contact is the number of leading zero bits of
Argon2id (version 0x13, 1,024 KiB memory, one iteration, parallelism one, 32-byte
output) with the 32-byte node digest as password and the ASCII bytes of
`MajDHT/1/identity-work` as salt. The work is a property of the signing key, so
the contact carries no proof field. Nodes reject requests, responses, lookup
referrals, swarm peers, Traversal nodes and introductions whose identity work is
below their configured `IdentityWorkBits`
(default 12); every node of a network must use the same value. A node evaluates
each identity once per process and at most 128 unknown identities per second; an
identity beyond that budget counts as having no work until it is evaluated later.

A **hint** names a Traversal node that the owner holds a live session with:

```
digest(nodeId), integer(endpointCount 1..2), endpointCount × (string(address), integer(tcpPort), integer(udpPort))
```

Hints name distinct nodes other than the owner. A requester that cannot reach
the owner directly asks a hinted node for its contact with Hello, checks that the
answering node has the hinted identifier, and punches through it. A hint is
therefore the owner's claim only, and a false one fails without harm.

The signed payload is at most 1,024 bytes and an encoded contact at most 1,100
bytes. Receivers replace a stored contact only with a higher sequence. The
implementation issues one-day leases, re-signs a contact in time and whenever its
hints change.

## Manifest and infohash

A manifest describes immutable content. It is not signed and does not expire:

| Field | Type |
| --- | --- |
| Domain | string `MajDHT/2/manifest` |
| Length | integer 0..1073741824 |
| Block size | integer 1024..32768 |
| Merkle root | digest, the domain-separated tree root |

The **infohash** is SHA-256 of this encoding. It is an identifier in the same
256-bit space as node IDs and is the routing ID of the content. Whoever trusts an
infohash can verify the manifest, and with it every block, no matter which peer
sent them; there is no separate digest of the complete file. The encoding is
canonical, and a manifest takes at most 96 bytes.

Block count is `max(1, ceil(length / blockSize))` and at most 262,144, so that
the bitfield of a peer fits into one envelope. Empty content has one zero-length
block. Only the final block may be shorter than `blockSize`.

Leaves are `SHA256(0x00 || rawBlock)`. Parents are
`SHA256(0x01 || leftDigest || rightDigest)`. Duplicate the last node at each odd
level. A proof lists sibling digests from the leaf upward; odd indices place
the sibling on the left and even indices place it on the right, dividing the
index by two at every level. Proof depth must equal the depth implied by the
block count. Where the last node of an odd level is its own sibling, the proof
must repeat that node, and any other digest is rejected: a node that accepted
it could not prove the block to others. Verify exact raw-block length, proof
depth and root before accepting a block.

The protocol has no names, revisions or withdrawals. An application that wants
to replace content publishes a new infohash and distributes it over a channel it
trusts. As in BitTorrent, any node can announce any infohash; a false announcement
costs a requester one failed question, but cannot make it accept false content.

A **bitfield** has one bit per block, set for the blocks a peer can serve. The
first block is the highest bit of the first byte. Its length must match the block
count, and unused trailing bits must be zero.

## Encrypted envelope

The outer envelope is `bytes(header), bytes(ciphertextWith16ByteTag)`.
The header is the following canonical sequence:

1. string `MajDHT/2/envelope`.
2. One operation byte: Ping=1, Find=2, Announce=3, Block=4, Have=5, Traversal=6,
   Punch=7, Hello=8. Every other value is rejected. Set bit 7 for a response.
3. Final recipient node-ID string.
4. Fresh ephemeral X25519 public key, exactly 32 bytes.
5. Fresh random nonce, exactly 12 bytes.

Generate a fresh ephemeral X25519 private key for every envelope, including
responses. Compute X25519 with the final recipient's signed agreement public
key; reject invalid/all-zero shared secrets. HKDF-SHA256 uses the shared
secret as IKM, `SHA256(header)` as salt, ASCII `MajDHT/2/envelope` as info, and
32 output bytes. Encrypt using ChaCha20-Poly1305 with the nonce and complete
canonical header as additional authenticated data.

The encrypted plaintext is `bytes(message), bytes(signature)`. Message fields:

1. Signed sender contact bytes.
2. Random 128-bit request-ID bytes; responses echo the request ID.
3. Issued Unix timestamp, within plus/minus 120 seconds of the receiver clock.
4. Operation body bytes.

The sender's Ed25519 signature covers exactly the canonical sequence
`bytes(header), bytes(message)`. Verify the contact and signature after AEAD
verification. Responses must match the expected final sender, request ID and
operation with response bit set. A response operation body always contains
`byte(status), bytes(result)`, where status 0 means success and 1 is a generic
rejection without private error details. Successful result bytes are described
below. Requests do not include this response status wrapper.

A Hello request (operation 8 without the response bit) is the only exception:
its sender does not yet know the recipient, so the header names 64 `0`
characters as recipient and 32 zero bytes as ephemeral key, and the second outer
field carries `bytes(message), bytes(signature)` in plaintext. The receiver
verifies the signature as usual and seals its Hello response normally to the
sender's contact.

Fresh sender ephemeral keys do not provide full forward secrecy: possession of
a recipient's static identity seed permits deriving its historical agreement
key. Socket connections are disposable; protocol security does not depend on a
long-lived TCP session.

## Operations

| Operation | Request body | Successful result |
| --- | --- | --- |
| Ping (1) | empty | empty; response envelope supplies the fresh contact |
| Find (2) | byte mode, digest target | peer list nearest nodes, peer list swarm peers |
| Announce (3) | digest infohash | empty |
| Block (4) | digest infohash, integer block index | bytes raw block, bytes proof (its sibling digests in one run) |
| Have (5) | byte mode, digest infohash | bytes manifest, bytes bitfield, peer list swarm peers, integer count (0..50), that many digests departed node ID |
| Traversal (6) | byte action, action-specific fields | see traversal |
| Punch (7) | raw 16-byte introduction ticket | empty |
| Hello (8) | empty | empty; response envelope supplies the contact |
| Leave (9) | integer count (1..256), that many digests infohash | empty |

Every node serves every operation.

A peer list is an integer count (0..16), followed by that many peers, each a
signed contact followed by the referrer's observed endpoints of it. Each contact
is independently verified. A responder reserves 488 bytes for every peer's
endpoint list and writes at most 26,000 bytes of peers per list, so a Find
response stays below the envelope limit even when contacts carry hints. A node
lists itself among the swarm peers with its contact and no endpoints, because it
does not know how others observe it; the requester pairs that entry with the
endpoint it reached the responder at.

**Find** mode 0 searches nodes near an identifier, and its second list is empty;
mode 1 also returns peers of the swarm whose infohash is the target. The peers are
chosen at random among those the responder knows, so repeated questions reveal
more of a large swarm. The responder lists itself first if it serves the content.

**Announce** lists the authenticated sender as a peer of a swarm at the source
endpoint the receiver observed; the body cannot name another node or address. The
completed TCP handshake or the UDP cookie already proved that address, so no
token as in BEP 5 is needed. The entry lapses after an hour unless the sender
repeats it. For each infohash a node keeps at most 64 peers, of which at most
three announced from one globally routed IPv4 /24 or IPv6 /32; loopback, private
and link-local sources are not limited. A node without room rejects the request.
Success says nothing about whether the sender really has the content.

**Have** returns the manifest and the blocks the responder can serve now. The
requester checks that the manifest hashes to the requested infohash. A node that
downloads the content itself answers with the blocks it verified so far. It may
also ask the sender of a Have in return, because that sender takes part in the
swarm.

Have mode 0 asks for nothing else, and both lists are empty. Mode 1 also asks for
other peers of the swarm, like the peer exchange of BEP 11, and declares that the
requester takes part in the swarm and may be named to others. Other modes are
rejected. The list holds at most 20,000 bytes of peers. A node names only peers it
exchanged a Have with itself during the last five minutes: those that asked it in
mode 1, at the source it observed, and those that answered it, at the endpoint that
answered. It never passes on what it was merely told. A peer it only reached over a
punched path is named without endpoints if its contact has hints, and otherwise not
at all. The responder leaves out itself, the requester and contacts that expire
within five minutes, because a requester with a slightly faster clock would have to
reject the whole answer. The quotas of announced peers apply, but the two sets are
separate: Find never returns a peer that is only known from Have.

The second list holds the node IDs of at most 50 peers that the responder may have
named during the last five minutes and no longer does, the latest one first, like the
dropped peers of BEP 11. A peer gets there when it sends Leave, or when it fails a
download of the responder: it became unreachable, refused to serve the content or sent
false data. The responder never lists the requester, a peer it did not know or a
departure it was merely told of, and it removes a peer from the list as soon as they
exchange a Have again, so nobody is in both lists. A node that only uploads does not
notice when a peer disappears, and simply stops naming it after five minutes.

**Leave** tells that the sender no longer serves some infohashes. It speaks for its
authenticated sender only. The receiver removes the sender from the peers it returns
for these infohashes in Find and Have answers, and from its own running downloads of
them; infohashes under which it does not know the sender are ignored. A node sends
Leave when it withdraws content, when a download ends without the content, and when it
stops. The recipients are the peers it exchanged a Have with during the last five
minutes, because they may be naming it, and only those that a direct or already punched
path reaches. The reference node sends each message once and waits at most one second
for the answers when it stops. Leave is a courtesy: a peer that misses it stops naming
the sender five minutes after their last exchange. Nodes that merely hold an
announcement are not told and forget it after an hour.

**Block** returns one block with its proof. The server reauthenticates stored
bytes before responding and rejects a block it does not have. A receiver verifies
the block against the manifest of its trusted infohash.

Hello lets a node learn the signed contact listening at a configured endpoint or
at the endpoint of a hint.

## Traversal

A **Traversal** node coordinates direct connections: it observes the endpoints
of its registrants and lets two registrants exchange those endpoints and a shared
ticket for TCP or UDP hole punching. Every node does this for others, within a
limit on registrations. Every Traversal request starts with an action byte. A
Traversal node never carries traffic between its registrants: like the BitTorrent
DHT, the network has no relay, so two peers that can neither dial nor punch each
other, in either direction, cannot communicate.

Clients register and poll with action 0 and no further request fields. The
response contains a byte indicating whether an introduction follows (0 or 1), and
that introduction when present. The registered endpoint is observed from the
actual authenticated socket, independently for TCP and UDP; it is never copied
from a requester-supplied address. Clients keep using their listening socket/port
for registration and probing.

Action 1 contains a target node ID as a string. The requester and target must
have live registrations on the receiving transport. The Traversal node queues an
introduction for the target and returns the matching target introduction to the
requester. An introduction contains bytes signed contact, the observed endpoint
(string canonical IP address, integer port), bytes random 16-byte ticket, and
integer expiry in Unix **milliseconds**. The ticket is shared only for this pair
and transport. Its expiry is bounded by the Traversal node's traversal budget and
both registration leases. Clients reject expired tickets, invalid contacts,
unsupported transports and mismatched address families.

Both peers send Punch directly and concurrently from their listening ports. Punch's body
is exactly the raw 16-byte ticket, without an inner length prefix. The receiver requires
an active matching ticket, authenticated sender identity, transport and exact observed
source endpoint before accepting a direct route; the only exception is a reverse
connection, described below. Responses retain the ordinary encrypted status wrapper. A
peer whose ticket arrives later may initially reject a probe; subsequent authenticated
retries use fresh request IDs to avoid replaying that rejection. Registration polling is
lifetime-owned and does not require inbound connectivity from the Traversal node.

A **reverse connection** reaches a peer whose NAT mapping depends on the destination
endpoint, from a node that accepts packets from any port. The Traversal node observed
another mapping of that peer than the one it uses towards the receiver, so the
introduced endpoint is dead and only the peer's own Punch can open the path. It needs no
message of its own: the receiver treats a Punch from a source other than the introduced
endpoint as a reverse connection when all of the following hold, and rejects it
otherwise:

- the ticket is active and the sender identity and transport match it, as for
  every Punch;
- the source address equals the introduced address, so that only the port differs.

The receiver answers such a Punch with success but records no route. It abandons
its outstanding probe and sends its own Punch, with the same ticket and a fresh
request ID, to the observed source: over UDP from its listener, over TCP on the
session the peer opened. Only a successful response authenticated by the
introduced identity records the route to that source. The peer sees this Punch
arrive from the introduced endpoint and applies the ordinary exact rule. A later
valid Punch from another port replaces an unconfirmed source, and probing stays
bounded by the ticket and the traversal budget.

A reverse connection cannot reflect traffic, because the receiver sends only to a
source that already returned a UDP cookie or completed a TCP handshake and that
presented a Punch signed by the introduced identity. It cannot capture a route
either: whoever replays or forwards a peer's Punch from another port still cannot
answer the confirming Punch, which is sealed to that peer and which the peer
rejects unless it arrives from the introduced endpoint.

The registries, per-transport introduction queues, client session loops, active
tickets and direct route cache all have explicit quotas and expiries. Default
registration leases last 30 seconds and refresh every second. Expired
registrations and completed expired tickets are reclaimed during negotiation.
Direct routes expire after five minutes or the signed peer lease, whichever
comes first. A failed direct route is removed and normal route selection resumes.

Both peers keep each of their punched routes open while it lives, because NAT
mappings, stateful firewalls and TCP sessions close after a period without
traffic and the peer then has to be punched again. Every half
`NatKeepAliveInterval` (default 15 seconds, at most 25 seconds) a node sends an
ordinary authenticated Ping over each route that has carried no successful
exchange for at least half an interval, except at the check right after an
answered keepalive. An idle route is therefore pinged once per interval and
never stays silent much longer than that, and a route in use is not pinged.
Over UDP the Ping uses the listener socket of the route; over TCP it uses the
punched session, which also renews the session's idle lifetime of at least 30
seconds at both ends. A route whose keepalive fails twice in a row after reaching the
network is removed; a keepalive the node could not send because its outgoing
exchange limit was reached does not count.

A node registers with its bootstrap nodes first. While fewer than two of its
sessions are live, maintenance adds random routed nodes, all of which answered it
directly before.

A requester tries a destination's observed endpoints, most recently observed
first, each with the preferred and then the other transport. After direct failure
of a Have or Block request it punches through each hinted Traversal node and then
through the nodes it holds sessions with itself, repeating the request over the
first path that opens; a path that accepts probes but drops the request does not
end the search. Punching needs a registration on the punched transport only: the
requester registers right before asking for the introduction and need not keep a
session with that Traversal node. Find and Announce requests are never punched,
because another node can always answer them instead. If both peers' mappings depend
on the destination, punching fails and the requester uses other peers.

## Downloading

A requester looks up the swarm of an infohash with Find mode 1 and sends Have to
several of its peers at once. The first manifest that matches the infohash
describes the content; all answers together tell which peer has which block. The
rest is up to the requester, because every block is verified on its own.

A lookup is not the only way into a swarm. An application may know endpoints of nodes
that serve the content, like the peer addresses in a magnet link of BitTorrent. The
requester learns the contact listening there with Hello and sends it Have like any
other peer; the infohash authenticates the answer, whoever gives it. One such node is
enough even without a DHT, because its peer list leads to the others.

The reference node

- announces itself when it starts downloading and serves each block as soon as it
  verified and stored it;
- requests the block that the fewest known peers have, at random among equals, so
  that rare blocks spread before their holders leave;
- requests a block from a second peer once every block that some peer has is
  requested, and discards the slower answer instead of cancelling the request;
- repeats Have every two seconds to peers that lack blocks, and the lookup every 30
  seconds, or after two seconds if it has no peer left;
- contacts up to 16 endpoints named by the application while the first lookup runs, and
  repeats this like the lookup as long as the node there does not take part, unless it
  sent false data;
- asks every peer in mode 1 at first and every 30 seconds, including peers that have
  every block, which it does not drop if they fail to answer this question;
- ignores a peer that sent a false block or manifest for the rest of the download,
  and drops one that refused three blocks or that no path reaches until it is found
  again;
- fails once no block arrived for a minute.

The peers named in a Have answer are hearsay: their contacts are signed, but their
endpoints are claims of the responder. The reference node uses them as candidates for
the current download only and adds them neither to the routing table nor to the peers
it names, until they answer it. It checks their identity work, and it limits what
false names can do:

- together with the peers that asked this node, they fill at most half of the 64
  places of a download, and at most three come from one global network;
- at most four of the eight concurrent questions go to named peers that never
  answered;
- one that failed is not accepted from such a list again during the download, and
  after 256 failures no more are accepted at all; a lookup can still return it;
- a lookup result or a request from the same node replaces a named peer that did not
  answer yet.

The departed peers are hearsay as well: otherwise one malicious peer could talk a
download out of all others. The reference node therefore only lets a responder take
back what it said itself. It removes a named peer that never answered and is not being
asked once everybody who named it lists it as departed. This is no failure, so the peer
may be named again. Peers that answered, that a lookup returned or that asked this node
stay.

A node that only wants the manifest uses mode 0, so nobody is told about it.

There is no choking and no upload limit besides the general limit on concurrent
requests.

## TCP

Connections retain a stream of framed encrypted requests and responses. Prefix
each envelope with its unsigned 32-bit big-endian byte length. Reject zero
lengths and lengths over 60,000 before allocating the body. Partial reads must
fill the complete frame; EOF before completion is a failure.

A session serializes its outbound requests and complete frame writes, while an
independent reader dispatches incoming requests and delivers response frames.
The visible response bit only selects dispatch; the node still authenticates
the sender, operation and request ID before accepting a result. Both peers can
send requests concurrently, including during TCP simultaneous open. Cached
sessions are bounded by MaxConcurrentRequests and expire after an idle period
of at least 30 seconds or four request timeouts. Other requests may wait for the
same session, so cancelling a request does not close it: the session discards the
late response before it sends the next request, so that the response cannot
satisfy that request. A session closes when a request stays unanswered for the
request timeout after it was sent.

After an orderly close, the system of the side that closed first keeps the pair of
endpoints busy for up to some minutes (`TIME_WAIT`). Since connections start at the
listening port, as described below, some systems, such as macOS, refuse to connect
that side to the peer again meanwhile; Linux reuses the pair if the connection had TCP
timestamps. The reference node therefore resets a connection right after it ended the
stream, unless the peer may still be waiting for a response: when a request stayed
unanswered, when the peer answered everything sent before, or when the last frame is
older than the request timeout. A reset alone could get lost, because it is sent only
once. Treat it like any other end of the connection.

A dual-stack node binds one IPv6-only listener and one IPv4 listener on the same
configured port numbers. The listener and outgoing sockets of an address family
enable endpoint reuse and use the same bound source address and port, so the
source a peer observes is the listening port. Successful punched sessions remain
available for subsequent RPCs and file blocks. Platforms and middleboxes can
reject reuse or simultaneous open; failure permits another transport or another
Traversal node.

## UDP

UDP transport frames start with the four bytes `4d 44 55 01` and one kind byte.
These frames wrap encrypted envelopes; the address cookie contains no private
application data. Transport frame bodies below use fixed offsets, without the
64-bit length prefixes used inside encrypted envelopes.

| Kind | Fixed-layout body after the five-byte header |
| --- | --- |
| Hello (0) | 32-byte sealed-request SHA-256, 32 bytes padding; exactly 69 total bytes |
| Challenge (1) | 32-byte cookie, echoed 32-byte request digest; exactly 69 total bytes |
| Request (2) | 32-byte cookie, complete opaque encrypted request |
| Legacy response (3) | complete opaque encrypted response; accepted only when one request is pending for that endpoint |
| Correlated response (4) | 32-byte sealed-request SHA-256, complete opaque encrypted response |

Before sending a request, the client sends Hello and waits for a same-size
Challenge. It checks the echoed request digest, then sends Request and waits
for a correlated Response (4). The shared receive loop pins both the exact
source endpoint and request digest, allowing concurrent RPCs and incoming
requests on the node's bound listener. Unsolicited or mismatched challenges and
replies cannot occupy another request's completion slot. A legacy Response (3)
is accepted only when exactly one request is pending for its pinned endpoint;
otherwise it is discarded as ambiguous. Its decrypted response must still match
the original sender, operation and request ID.

Every retry retains the same bound UDP socket, sealed application request and
request ID. Defaults: three attempts, which share one timeout of five seconds.
Punching uses shorter retries within one request budget. Losing a response
retransmits the cookie-bearing request and receives cached identical encrypted
response bytes. Each address family uses its own UDP socket. Ordinary outbound
UDP can allocate one shared socket per address family without a UDP listener,
but that socket cannot receive incoming requests or support UDP punching.

The stateless cookie is HMAC-SHA256 with a per-running-node random 32-byte secret
over the canonical sequence `bytes(sourceAddress.GetAddressBytes()),
integer(sourcePort), integer(floor(serverUnixSeconds / 60)), bytes(requestDigest)`.
The server accepts the current or immediately previous one-minute window.
It never decrypts or dispatches a Request without verifying this cookie against
the observed source. Invalid frames are silently discarded. This avoids
amplified block responses to spoofed source addresses; Hello/Challenge have equal
sizes. The absolute transport datagram limit is 60,037 bytes.

After envelope authentication, coalesce identical sender-ID/request-ID pairs.
Reusing the same ID with a different operation or body is rejected. A bounded
reply cache holds completed ciphertext responses for up to two minutes, with
early eviction allowed under capacity pressure. Operations are idempotent under
retransmission.
UDP sends a whole request again after loss; large blocks rely on IP fragmentation.

## Routing and refresh

Use 256 XOR-distance buckets indexed by the most significant set bit of
`localNodeId XOR remoteNodeId`. Each bucket retains at most k live contacts
(default k=8), ordered by recent authenticated observation, each with the
endpoints the node observed for it. A contact is admitted only at an endpoint the
node itself observed: the destination that answered a request sent to one of the
contact's known endpoints, or the source of an inbound request once the sender
answered a direct Ping at that source, at most 16 verifications at a time and
eight per source network per minute. A routed sender that sends from a source
the node never observed for it, such as after a restart on another port or
behind a new NAT mapping, is verified at that source the same way, and the
answered source is merged into its endpoints. Nodes behind NAT can therefore appear
in the tables of nodes they exchanged packets with, as in the BitTorrent DHT;
lookups tolerate that they do not answer others. Responses over punched routes and
hosted registrations never admit a contact; they refresh a known one.

A contact that fails three requests in a row is removed; one answer resets the
count. A full bucket admits a new contact only in place of one with failures. While
none has failed, it keeps up to k verified contacts as replacements, the oldest of
which make room for newer ones. The most recently verified replacement takes the place
of a contact that is removed or expires; as it may have gone offline meanwhile, its
first failure removes it again unless it answered before. Replacements are neither
queried nor referred to others, and the limits below apply to them too. A
bucket admits at most two contacts and the table at most ten whose admission
addresses share one globally routed IPv4 /24 or IPv6 /32. A higher contact
sequence replaces the stored contact; a new observation of a known contact merges
into its endpoints, at most one per address and four in total.

Iterative lookups split the nearest k routed peers round robin into
`DisjointLookupPaths` paths (default 3). Each path keeps alpha queries (default 3)
to its nearest unqueried candidates in flight and sends the next one as soon as
one is answered. A node that is silent for one second no longer counts as in
flight: the path queries another node in addition, and tries the other transport
of the silent one in parallel. Late answers still count. After the request timeout
(default five seconds in total for all transports) the node counts as failed. A
path ends when the nearest k candidates it knows have answered, failed or fallen
silent, or when its share of the query budget (default 64 in total) is used. A node
queried by one path is never queried by another, and referrals already claimed by
another path are ignored. All lookups of a node together use at most half of its
outgoing requests. The lookup merges the paths: the nearest nodes that answered and
the union of the swarm peers.

A node announces its content to the k nearest nodes the lookup of the infohash
returned, repeats this every `RepublishInterval` (default 30 minutes, at most 45),
which keeps the announcement alive and reaches nodes that joined near the infohash
since, and once more five seconds after its hints changed.

Maintenance renews the contact, prunes lapsed announcements, retries the configured
bootstrap endpoints while the routing table is empty, looks up the local node ID,
replaces lapsed Traversal sessions, refreshes buckets and reannounces local content.

As in BEP 5, a bucket is refreshed by looking up a random identifier in it once it had
no lookup for `BucketRefreshInterval` (default 15 minutes), or none at all yet. Only
the node's own lookups count; requests of others do not keep a bucket fresh. The
buckets nearer than the k nearest known nodes are left out, because the lookup of the
local node ID covers them. One maintenance pass refreshes at most eight buckets, the
longest neglected ones first.

The implementation does not probe the contacts of a full bucket to make room for a new
one; use multiple independently trusted bootstrap endpoints when resilience to
partitions or hostile peers is required.
