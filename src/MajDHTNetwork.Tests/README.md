# MajDHTNetwork tests

This .NET 11 xUnit v3 project references the production `netstandard2.1` library
in `Tools/CSharp/MajDHTNetwork`. It opens real loopback TCP/UDP sockets and uses
in-memory streams/stores. It does not import or build the Unity project.

```powershell
Push-Location Tools/Tests/MajDHTNetwork.Tests
dotnet restore MajDHTNetwork.Tests.csproj --locked-mode
dotnet test MajDHTNetwork.Tests.csproj --configuration Release --no-restore
Pop-Location
```

Run from this directory so `global.json` selects a stable .NET 11 SDK. The
explicit framework versions are xUnit v3 3.2.2, the Visual Studio/VSTest adapter
3.1.5 and Microsoft.NET.Test.Sdk 17.14.1. `packages.lock.json` pins their complete
restore graph. Every behavior is an independently discovered Fact or Theory;
Merkle file sizes and single-transport scenarios are separate theory rows.
Socket tests have per-case cancellation deadlines of at most 90 seconds;
unsupported IPv6 is reported as a skipped test.

The project compiles only `src/**/*.cs`. The artifact consumer source and any
locally generated consumer projects cannot be compiled into the test assembly.
Build outputs, test results and isolated package-consumer caches live under
ignored `bin/`, `obj/`, `TestResults/` and `.work/` directories.

## Selecting tests

```powershell
dotnet test MajDHTNetwork.Tests.csproj --configuration Release --list-tests
dotnet test MajDHTNetwork.Tests.csproj --configuration Release --filter 'Category=Allocation' --logger 'console;verbosity=detailed'
dotnet test MajDHTNetwork.Tests.csproj --configuration Release --filter 'Category!=Allocation'
dotnet test MajDHTNetwork.Tests.csproj --configuration Release --filter 'Category=NAT|FullyQualifiedName~NatQuotaTests|FullyQualifiedName~NatFallbackTests'
```

Allocation measurements belong to the nonparallel `AllocationCollection`.
xUnit finishes parallel collections before running it exclusively. No live node
or other test shares its measured intervals. Each workload warms providers and
pools before reading `GC.GetAllocatedBytesForCurrentThread`; output and assertions
occur after the interval. All seven original byte budgets remain unchanged:
codec 2,048; Merkle leaf 1,024; 128-leaf tree 16,000; hexadecimal formatting 256;
encrypted packet 150,000; cached block read 64; disabled logger 0 bytes/operation.
Measurements cover managed allocations on the executing thread and exclude
network I/O and native allocations. `ValueTypeTests` joins the same exclusive
collection; its additional allocation fact requires zero total bytes over
10,000 warmed Packet construction/copy operations.

## Distribution validation

```powershell
./Tools/CSharp/MajDHTNetwork/Publish.ps1 -Version 0.1.0
./Tools/Tests/MajDHTNetwork.Tests/ValidatePackage.ps1 -Version 0.1.0
```

Run these commands from the repository root. Publication runs the formal test
project before packing and then runs both binary consumers. The standalone
validation command reuses already-created artifacts. The NuGet consumer uses a
new isolated package cache and local feeds, preventing reuse of an older package
with the same version. Both the NuGet and loose-DLL consumers compile only
against distributed binaries and execute a verified two-node transfer and the
public span APIs. Package inspection rejects leaked test sources/build folders
and requires the DLL, XML documentation, README, protocol document and license.

## Project layout

| Files | Responsibility |
| --- | --- |
| `MajDHTNetwork.Tests.csproj`, `global.json`, `packages.lock.json`, `xunit.runner.json` | Test project, stable SDK selection, locked dependencies and runner parallelism. |
| `ValidatePackage.ps1`, `ConsumerSmoke/Program.cs` | Isolated NuGet and loose-DLL consumption of distributed artifacts. |
| `src/ProtocolTests.cs`, `src/UdpCookieTests.cs` | Identity, authenticated envelopes, malformed protocol input and address cookies. |
| `src/CryptoCompatibilityTests.cs` | HKDF vectors, raw-scalar keys, envelopes checked against a reference implementation, low-order keys and the cache of verified contacts. |
| `src/ProtocolMessageTests.cs`, `src/BitfieldTests.cs` | Round trips and rejection rules of the public operation codecs: response status, peer lists with observed endpoints, Find, Announce, Have, Block, Punch, both Traversal actions, and bitfields. |
| `src/CustomNodeTests.cs`, `src/MinimalProtocolNode.cs` | A node written only against the public protocol API that serves, indexes, downloads from and is downloaded from by reference nodes. |
| `src/ContactTests.cs`, `src/BootstrapTests.cs` | Contact hint rules, observed-endpoint merging and encoding, Hello envelopes, address options, endpoint bootstrap, manual peer addition by address and port with a transport preference, and dual-stack listeners. |
| `src/RoutingSnapshotTests.cs` | Exporting the routing table and restoring it on another node over TCP and UDP, skipping unreachable and re-identified endpoints, and rejecting malformed snapshots. |
| `src/LookupPathTests.cs`, `src/SilentNodeTests.cs` | Lookups that move on after one second of silence, use late answers, try the other transport of a silent node and collect swarm peers from all answers. |
| `src/BucketActivityTests.cs`, `src/BucketRefreshTests.cs` | Which distance buckets are due for a refresh at given times, random targets within a bucket, and maintenance that finds distant nodes and refreshes each bucket once per interval. |
| `src/RecentSwarmPeersTests.cs`, `src/SwarmIntroductionTests.cs`, `src/SilentNodes.cs` | Which recently met peers a node names to others, downloads completed by introduced peers over direct and punched paths, introductions of nodes that never answer, and introductions that are taken back. |
| `src/SwarmIndexTests.cs`, `src/LocalContentTableTests.cs` | Limits, random selection and expiry of the announcements a node keeps, and the lifetime of published and partially downloaded content. |
| `src/PublicationConcurrencyTests.cs`, `src/AnnouncementGateTests.cs`, `src/ReannouncementTests.cs` | Publications that read their streams concurrently and stay within the outgoing request budget, and scheduled reannouncements that yield to them until their deadline. |
| `src/TraversalAssistanceTests.cs` | Ordinary nodes that introduce the nodes that joined through them, and replacement of offline assistants by routed nodes. |
| `src/RoutingCustomizationTests.cs` | Default route ordering over observed endpoints, hinted Traversal nodes before own registrations, custom routing-table initialization and result filtering, and a custom route selector forcing a punched path. |
| `src/DownloadStatisticsTests.cs` | Per-peer and per-route packet-loss statistics through a lossy UDP proxy, loss-ranked default routes and Traversal nodes, concurrent downloads from two peers within per-peer limits, and download option validation. |
| `src/BlockPickerTests.cs`, `src/SwarmSchedulerTests.cs` | Pure scheduling logic: rarest blocks first, repeated last blocks, ranking, dropping and banning of peers, and the limits of introduced ones. |
| `src/PartialContentTests.cs`, `src/SwarmDownloadTests.cs`, `src/GatedStore.cs` | Nodes that serve blocks while they download, incomplete peers that complete each other, slow and false peers, peers found later, stalled downloads and destination streams. |
| `src/InitialPeersTests.cs`, `src/InitialPeerDownloadTests.cs`, `src/FixedRoutingTable.cs` | Downloads without a DHT that start from known endpoints: when these are contacted, useless and outdated ones, slow lookups, lost and banned peers, and endpoints saved in the resume state. |
| `src/AnsweredPeersTests.cs`, `src/DownloadStateTests.cs`, `src/DownloadResumeTests.cs` | Which endpoints the resume state keeps, its encoding, and resumed downloads that request only missing and altered blocks. |
| `src/AttackSurfaceTests.cs`, `src/ScriptedPeer.cs` | Scripted malicious peers: Hello envelopes that name a recipient, hints that name another node's endpoint, copied hints, failover from an offline provider and malformed contacts. |
| `src/SybilResistanceTests.cs` | Identity proof-of-work enforcement for senders and referrals, routing admission only after verification at the observed source, per-network routing and announcement limits, and disjoint lookups that still find a peer hidden behind Sybil referrals. |
| `src/TestDefaults.cs` | Module initializer that disables the default identity work for short-lived test nodes; Sybil tests set `IdentityWorkBits` explicitly. |
| `src/EvaluationBudgetTests.cs` | The per-window evaluation budget at given times: its limit, the exact window end, and idle time that is not saved up. |
| `src/IdentityPuzzleTests.cs`, `src/IdentityPuzzleCollection.cs` | Exclusive check that uncached identities beyond the per-second Argon2id budget are not evaluated until a later contact, on hosts of any speed. |
| `src/SwarmDepartureTests.cs` | Nodes that withdraw content, stop a download, stop altogether or disappear and are listed as departed; that nobody can speak for others or stop a download with false departures, and that stopping never waits long. |
| `src/StopProvidingTests.cs` | Local `StopProviding`, after which blocks are refused and peers are no longer named. |
| `src/ContentFallbackTests.cs`, `src/LeafImportTests.cs` | Importing a local copy for a known manifest, publishing from persisted leaves without reading blocks, rejected imports, the configurable local leaf quota, and pull-through serving through `IDHTContentFallback`, including declining and failing fallbacks. |
| `src/MemoryTests.cs`, `src/ContentStoreTests.cs` | Span APIs, borrowed/owned memory, owned frame views, immutable snapshots and bounded cache eviction. |
| `src/FrameOwnershipTests.cs` | Pooled receive frames released only after their consumers copied what they keep: stored, written and publicly read blocks survive array-pool churn after TCP and UDP downloads. |
| `src/RoutingTests.cs`, `src/LoggingTests.cs` | Default Kademlia table XOR distance ordering, removal after three failures, replacement of failing contacts, the choice and limits of the replacements a full bucket keeps, and structured logging contracts. |
| `src/ManifestTests.cs`, `src/MerkleTests.cs`, `src/NetworkTests.cs` | Fixed infohash vectors, content geometry, trees filled block by block, discovery and malicious-provider recovery. |
| `src/TransportTests.cs`, `src/TransportSessionTests.cs` | Dual listeners, IPv6, fallback/loss/replay, persistent duplex TCP that survives rejected incoming and cancelled outgoing requests, and endpoint-pinned UDP demultiplexing. |
| `src/TcpSessionCacheTests.cs` | Bounded TCP session cache: eviction of the oldest idle session, refusal while every session is busy, replacement of a closed session by another live one, and connection attempts that outlive a cancelled request while others wait. |
| `src/TcpReconnectionTests.cs` | Connecting to the same endpoint again right after a session with it ended by a timeout, eviction or restart, and complete delivery of the last response before a stop. |
| `src/NodeStateTests.cs` | Bounds of single node components without a running node: replay coalescing, conflicts and a full replay cache, sliding-window quotas, and eviction, replacement and keepalive spacing in the punched-route table. |
| `src/LeaseTests.cs`, `src/LifecycleTests.cs` | Contact renewal, a full announcement index, cancellation and shutdown. |
| `src/NATTests.cs`, `src/NATProtocolPeer.cs`, `src/NatQuotaTests.cs`, `src/NatFallbackTests.cs` | Punched direct routes, hidden providers reached through hinted Traversal nodes without a session slot, adversarial probes, hosted registration quotas and trying the next Traversal node after a punched path drops requests. |
| `src/DirectRouteKeepAliveTests.cs`, `src/FlowTimeoutUdpNat.cs`, `src/TranslatingTraversalNode.cs` | Keepalive of punched TCP and UDP routes: idle routes pinged once per interval from both ends, busy routes not pinged, dead routes dropped, and idle UDP routes kept open, or lost without timely keepalives, through user-space loopback NATs whose port-restricted flows expire without outbound traffic, coordinated by a Traversal node that translates endpoints per NAT. |
| `src/ReverseConnectionTests.cs`, `src/SymmetricNatObserver.cs` | Providers behind simulated endpoint-dependent mappings that connect to a downloader in reverse over TCP and UDP, and rejection of forged tickets, other identities, addresses and transports, and unconfirmed sources. |
| `src/ValueTypeTests.cs` | Packet defaults, value semantics, input boundaries, ownership and zero-allocation operations. |
| `src/AllocationTests.cs`, `src/AllocationCollection.cs` | Original allocation budgets and exclusive measurement scheduling. |
| `src/LossyUdpProxy.cs`, `src/BlockingStore.cs`, `src/ThreeNodeNetwork.cs`, `src/TestSupport.cs`, `src/TestLogger.cs` | Shared real-socket fixtures including a lossy UDP proxy that pumps both directions, cancellation-aware storage, byte checks, first-endpoint peer helpers and diagnostic capture. |

## Preserved coverage

- Public root namespace, span imports/exports, borrowed decoder slices,
  retained owned/decrypted bytes, post-eviction cache snapshots and sparse XOR routing.
- RFC 8032 Ed25519 vectors, nonzero signature offsets, structured logger state,
  severity, private exception redaction, disabled events and provider failures.
- Seven warmed allocation regressions with the original iteration counts/budgets.
- Stable identity restoration, defensive seed exports and signed contact round trips.
- Contact rules: contacts carry no endpoints of their own, and hints name at most
  three distinct other nodes with one or two endpoints; observed endpoints merge
  per address, keep at most four addresses and round trip with their contact.
- Signed plaintext Hello envelopes, and their tamper detection;
  dual-stack and bootstrap-endpoint option validation.
- Background and explicit endpoint bootstrap over TCP and UDP, missing and
  unreachable endpoints, and IPv4-only and IPv6-only clients of one dual-stack node.
- Packet copy and nullable semantics, constructor validation and borrowed/owned
  memory contracts.
- Authenticated envelope round trips, recipient substitution, sender impersonation,
  ciphertext modification, unassigned operations and invalid wire lengths.
- Public operation codecs shared with the reference node, and interoperability of a
  custom node built only on the public API with `MajDHTNode` in both directions.
- Fixed infohash vectors, empty/exact/partial/odd Merkle geometry, changed blocks,
  wrong positions and modified proof paths, including unpaired nodes that are not
  paired with themselves.
- Real three-node TCP-only and UDP-only discovery and complete multi-block
  downloads.
- Incomplete nodes that complete each other after the original provider left, the
  rarest blocks first, bans for false blocks, stalls and resumed downloads.
- Lookups that finish in about one second although routed nodes are silent.
- Automatic punching after a stale observed endpoint fails, through a Traversal
  node both sides registered with or one known only from the provider's hints.
- Authenticated malicious-provider responses rejected before healthy-provider retry.
- Dual listeners, TCP-to-UDP fallback, option snapshots and IPv6 transfers.
- A real UDP proxy dropping the first encrypted response, retransmission and
  byte-identical replay-cached encrypted replies.
- A punched TCP connection accepting requests in both directions and retaining
  the original connection for 24 subsequent RPCs after the remote listener closes.
- Concurrent UDP replies delivered in reverse order, digest correlation and
  rejection of an authentic response from an unpinned source endpoint.
- Non-amplifying UDP cookies bound to source port and complete request digest.
- Bounded cache/announcement/file quotas, expiry reclamation, contact renewal and
  reannouncement by maintenance.
- Malformed TCP frame rejection, precancelled operations,
  lifetime cancellation, repeated stop/dispose and outstanding storage-read drainage.
- TCP-only and UDP-only traversal registration and direct-route authentication
  towards peers known only at an address where nothing listens. After the
  Traversal node stops, repeated concurrent bidirectional block requests and full
  downloads still succeed over the punched routes.
- A registration that survives a stale observed port on the other transport, and
  introductions refused on a transport the target never registered.
- Absent targets, disabled traversal, maintained Traversal
  node quotas, invalid timing/size limits, caller cancellation and
  Stop drainage of polling/probes.
- Authenticated protocol injection of forged tokens, invalid token lengths and a
  correct ticket from a substituted source endpoint; rejected probes cannot enable
  an ordinary transfer after the Traversal node stops, while the same content
  provider is verified via its real address.
- Hosted traversal registration quotas and expiry reclamation.
- The next Traversal node is tried when punching authenticates but the request over
  the punched path is discarded.

## Adding regressions

Add a focused `[Fact]` for one behavior or `[Theory]` with `[InlineData]` rows for
transport/input variants. Name the test after its observable contract. Keep
assertions in the discovered test method and reuse `TestSupport` only for
loopback setup/byte comparison. Socket tests should use a local cancellation
deadline and asynchronously dispose every node, transport, proxy and test store.
Use actual protocol serialization and socket exchange for adversarial cases.
`TestSupport.Options` disables NAT traversal, so tests of direct access cannot be
masked by an automatically punched route. NAT tests deliberately enable traversal, use bounded short polling
intervals and stop the Traversal node before asserting sustained direct transfers;
they hand a peer's contact to the other side at an address where nothing listens,
because a node's real listener is otherwise directly reachable on loopback.
New allocation facts must join `AllocationCollection`, stay synchronous during
the measurement and write diagnostics only after measuring. Add a category trait
when a group needs an independent CI filter.

These tests exercise the real .NET Standard library on the current host runtime.
Unity 6000.3.17f1 import, Mono/IL2CPP, Player, Linux/macOS, Android/iOS, physical
NATs/WAN loss/MTU behavior, throughput, mobile suspension, hardware and security
certification require their own integration validation and remain unverified.
