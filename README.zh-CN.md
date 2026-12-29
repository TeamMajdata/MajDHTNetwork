# MajDHTNetwork

[English](README.md) | **简体中文**

MajDHTNetwork 是一个独立的 **.NET Standard 2.1** 类库，命名空间为
`MajDHTNetwork`。它像 BitTorrent 一样在对等节点之间分发文件：内容由 **infohash** 标识，DHT 负责
找到拥有它的节点；每个 `MajDHTNode` 都能查找、发布、下载和提供内容，并帮助 NAT 之后的其他节点建立直连。
本类库不依赖任何 Unity 程序集，也不会自行打开文件或目录：所有流都由调用方提供。
它使用自己的 **MajDHT v2** 协议，与 BitTorrent 网络和 MajDHT v1 均不兼容。

线协议规范见 [PROTOCOL.md](PROTOCOL.md)（[中文](PROTOCOL.zh-CN.md)）。

## 目录

- [亮点](#亮点)
- [环境要求](#环境要求)
- [仓库结构](#仓库结构)
- [构建](#构建)
- [快速开始](#快速开始)
- [公共 API](#公共-api)
- [用协议 API 实现自己的节点](#用协议-api-实现自己的节点)
- [infohash 与完整性](#infohash-与完整性)
- [下载](#下载)
- [加密](#加密)
- [引导与发现](#引导与发现)
- [TCP、UDP 与 NAT 穿透](#tcpudp-与-nat-穿透)
- [自定义选路](#自定义选路)
- [存储、配额与生命周期](#存储配额与生命周期)
- [日志](#日志)
- [内存所有权与内存分配](#内存所有权与内存分配)
- [安全范围](#安全范围)
- [测试与验证](#测试与验证)
- [打包与分发](#打包与分发)
- [许可证](#许可证)

## 亮点

- **节点对等。** 没有角色、tracker 或特权服务器。每个节点都能查找、发布、下载和提供内容，为他人保存
  宣告，并为其他节点牵线。
- **以 infohash 寻址。** infohash 可认证长度、块大小以及每一个数据块，无论它由哪个节点发送。
- **swarm 下载。** 节点校验完一块就立即对外提供，优先请求最稀缺的块，并支持断点续传。
- **加密的请求。** 每个 RPC 都使用全新的临时 X25519 协商、HKDF-SHA256 与
  ChaCha20-Poly1305，并用 Ed25519 签名覆盖信封转录与明文。
- **两种传输层。** 长度前缀的 TCP，以及带非放大源地址 Cookie、重试与有界重放缓存的
  数据报 UDP。
- **只有被观测到的端点。** 没有节点会宣告自己在哪里监听：一个节点的端点以与它交换数据包的
  对端所观测到的为准，推荐时随签名联系人一起携带的是推荐方的观测结果。
- **能打洞，没有中继。** 与 BitTorrent 一样，任何节点都能为另外两个节点牵线，进行 TCP 或 UDP 打洞。没有节点
  替他人承载流量：每个请求都在通信双方之间直接传输。
- **双栈监听与端点引导。** 一个节点可以同时监听 IPv4 与 IPv6，并通过配置的引导端点
  加入网络。
- **可插拔存储。** 数据块由 `IDHTContentStore` 承载；默认的 `MemoryDHTContentStore`
  是有界的 LRU 缓存，应用也可以提供持久化存储。
- **开放的协议 API。** 信封、各操作的编解码器、Merkle、身份工作量与套接字传输层类型
  均为公开类型，应用可以实现自己的节点并与 `MajDHTNode` 互通。
- **与宿主无关。** 不使用 Unity 类型，不调用 `System.IO.File`/`FileStream`，日志走
  `Microsoft.Extensions.Logging` 的结构化接口。

## 环境要求

| 项目 | 取值 |
| --- | --- |
| 构建 SDK | .NET 11，由 `global.json` 选择（`11.0.100`，`rollForward: latestFeature`） |
| 类库目标框架 | `netstandard2.1`，`LangVersion` 9.0，已启用可空引用类型 |
| 测试宿主 | `net11.0`，xUnit v3 |
| 直接依赖 | `BouncyCastle.Cryptography` 2.7.0、`Microsoft.Extensions.Logging.Abstractions` 10.0.13 |
| 依赖锁定 | `packages.lock.json`（用 `--locked-mode` 还原） |

## 仓库结构

| 路径 | 内容 |
| --- | --- |
| `MajDHTNetwork.csproj` | 类库工程、包元数据，以及针对 `src/MajDHTNetwork/**/*.cs` 的显式 `Compile` 通配。 |
| `MajDHTNetwork.slnx` | 仅包含类库工程的解决方案。 |
| `src/MajDHTNetwork/` | 生产代码：节点、发现、内容、NAT、协议与传输。 |
| `src/MajDHTNetwork.Tests/` | .NET 11 xUnit v3 测试工程，使用真实回环套接字；不包含在类库工程中。 |
| `PROTOCOL.md`、`PROTOCOL.zh-CN.md` | 线协议规范（英文 / 中文）。 |
| `IMPLEMENTING.md`、`IMPLEMENTING.zh-CN.md` | 协议流程、公开 API 与自定义节点实现指南（英文 / 中文）。 |
| `Publish.ps1` | 发布脚本：构建、测试、打包、生成松散 DLL 归档并校验消费者。 |
| `LICENSE` | MIT 许可证。 |
| `global.json`、`packages.lock.json` | SDK 选择与锁定的依赖图。 |

## 构建

```powershell
dotnet restore MajDHTNetwork.csproj --locked-mode
dotnet build MajDHTNetwork.csproj --configuration Release --no-restore
```

产物为 `bin/Release/netstandard2.1/MajDHTNetwork.dll`，并附带英文 XML API 文档文件。
测试工程是独立工程，永远不会被编译进类库。

```powershell
dotnet test src/MajDHTNetwork.Tests/MajDHTNetwork.Tests.csproj --configuration Release
```

## 快速开始

取消令牌、流以及任何持久化的身份存储都由应用负责。下面是一段异步方法的方法体。

```csharp
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using MajDHTNetwork;

#nullable enable

// 在 IPv4 与 IPv6 上绑定显式端口；用 0 让操作系统分配端口，用 null 关闭对应监听器。
await using var provider = new MajDHTNode(new DHTNodeOptions
{
    ListenAddresses = new List<IPAddress> { IPAddress.Loopback, IPAddress.IPv6Loopback },
    TcpPort = 42000,
    UdpPort = 42000
});
await provider.StartAsync(cancellationToken);

// 通过已知节点的端点加入网络；该节点会自行返回它的签名联系人。
await using var downloader = new MajDHTNode(new DHTNodeOptions
{
    PreferredTransport = DHTTransport.Udp,
    BootstrapEndpoints = { new IPEndPoint(IPAddress.Loopback, 42000) }
});
await downloader.StartAsync(cancellationToken);
await downloader.BootstrapAsync(cancellationToken);

using var source = new MemoryStream(Encoding.UTF8.GetBytes("verified file content"));
var manifest = await provider.PublishAsync(source, cancellationToken);

// 通过可信的应用通道把 manifest.InfoHash 交给接收方。
using var destination = new MemoryStream();
await downloader.DownloadAsync(manifest.InfoHash, destination, cancellationToken);
```

用 `DHTIdentity.Create(options.IdentityWorkBits)` 创建一次身份（它会搜索满足网络身份工作量的
密钥，可能需要数秒），再用 `DHTIdentity(seed)` 从 `ExportSeed()` 的结果恢复，使节点 ID 与
工作量跨重启保持。构造节点时若不提供身份，节点会自行创建。当数据块需要比进程活得更久时，
实现 `IDHTContentStore`。

## 公共 API

### 节点操作

| 成员 | 用途 |
| --- | --- |
| `MajDHTNode(DHTNodeOptions?, DHTIdentity?, IDHTContentStore?, IDHTRoutingTable?, IDHTRouteSelector?, IDHTContentFallback?)` | 创建节点；所有参数都可选，缺省时在内部创建默认实现。 |
| `StartAsync(CancellationToken)` | 只绑定一次监听器；配置了引导端点时在后台开始引导；该令牌是生命周期令牌。 |
| `StopAsync()`、`DisposeAsync()`、`Dispose()` | 幂等的关闭流程；已停止的实例不能重启。 |
| `NodeId`、`LocalContact`、`LocalPeer`、`KnownPeers` | 本地身份指纹、本地签名联系人、该联系人配上本地监听端点以便带外交接，以及当前路由中的对等节点及其被观测到的端点。 |
| `BootstrapAsync(CancellationToken)` | 联系所有配置的引导端点，返回作出应答的端点数量。 |
| `AddPeerAsync(IPEndPoint, DHTTransport? preferredTransport, CancellationToken)` | 按地址与端口联系一个节点，先尝试指定的传输，准入该节点并以作出应答的端点返回它。 |
| `ExportRoutingTable()` | 导出当前路由联系人的身份与被观测到的端点以便持久化；随时可用。 |
| `RestoreRoutingTableAsync(ReadOnlyMemory<byte>, CancellationToken)` | 重新联系导出路由表中的节点，准入仍以保存的身份作出应答的节点，并返回准入数量。 |
| `FindNodesAsync(string routingId, CancellationToken)` | 迭代式 XOR 距离查找。 |
| `FindPeersAsync(string infoHash, CancellationToken)` | 查找宣告过某内容的节点。 |
| `GetManifestAsync(string infoHash, CancellationToken)` | 从本节点或 swarm 取得经过认证的清单；没有可达节点拥有它时返回 null。 |
| `PublishAsync(Stream, CancellationToken)` | 存储、提供并宣告一个流，返回其 `DHTManifest`。 |
| `PublishAsync(DHTManifest, ReadOnlyMemory<byte> leaves, CancellationToken)` | 用 Merkle 叶子提供并宣告内容存储中已有数据块的内容，不读取内容；返回接受宣告的节点数。 |
| `ImportContentAsync(DHTManifest, Stream, CancellationToken)` | 按已知清单校验本地副本，然后提供并宣告；返回接受宣告的节点数。 |
| `AnnounceAsync(string infoHash, CancellationToken)` | 立即重新宣告正在提供的内容；返回接受宣告的节点数。 |
| `StopProviding(string infoHash)` | 停止提供和宣告某内容；返回此前是否在提供。 |
| `DownloadAsync(string infoHash, Stream, CancellationToken)` | 下载并校验内容，返回其清单。 |
| `StartDownload(string infoHash, Stream, byte[]? resumeState, IReadOnlyList<IPEndPoint>? initialPeers)` | 在后台开始或恢复下载，可指定已知节点的端点，返回可查看进度、可导出状态的 `DHTDownload`。 |
| `ReadBlockAsync(DHTManifest, DHTPeer, int index, CancellationToken)` | 从一个节点读取并校验单个数据块。 |
| `RegisterTraversalAsync(DHTPeer traversal, CancellationToken)` | 向另一个节点登记，由它把其他节点引荐给本节点，并保持登记有效。 |
| `TryPunchAsync(DHTPeer peer, DHTPeer traversal, DHTTransport, CancellationToken)` | 尝试与登记在指定节点上的对端建立 TCP 或 UDP 直连。 |
| `PeerStatistics`、`GetPeerStatistics(string nodeId)` | 节点生命周期内按节点与路径收集的丢包统计。 |

### `DHTNodeOptions` 默认值

| 选项 | 默认值 |
| --- | --- |
| `ListenAddresses` | `{ IPAddress.Loopback }`（一到两项，每个地址族最多一项） |
| `BootstrapEndpoints` | 空（最多十六项） |
| `TcpPort`、`UdpPort` | `0`（由操作系统分配）；`null` 关闭对应监听器 |
| `PreferredTransport` | `DHTTransport.Tcp` |
| `BucketSize` | `8` |
| `LookupParallelism` | `3` |
| `MaxLookupQueries` | `64` |
| `MaxConcurrentRequests` | `32` |
| `MaxSwarms` | `1024`，即本节点为多少个 infohash 保存他人的宣告 |
| `MaxFileSize` | `1 GiB` |
| `BlockSize` | `16384`（允许 1 KiB–32 KiB） |
| `MaxLocalLeaves` | 本地提供内容的 Merkle 叶子总数 `131072`（允许 1–16,777,216） |
| `IdentityWorkBits` | `12`（允许 0–20；同一网络必须一致） |
| `DisjointLookupPaths` | `3`（允许 1–8） |
| `MaxConcurrentBlockRequests` | `8`（允许 1–64） |
| `MaxBlockRequestsPerPeer` | `2`（允许 1–16） |
| `DownloadStallTimeout` | `60 秒`（允许 100 毫秒–1 小时；这么久没有新数据块时下载失败） |
| `HaveRefreshInterval` | `2 秒`（允许 50 毫秒–5 分钟；多久向不完整的节点询问一次其拥有的块） |
| `PeerRefreshInterval` | `30 秒`（允许 50 毫秒–1 小时；下载期间多久查找一次更多节点，并向已有节点询问其他节点） |
| `RequestTimeout` | `5 秒` |
| `UdpAttempts` | `3`，合计不超过一个 `RequestTimeout` |
| `MaintenanceInterval` | `5 分钟` |
| `BucketRefreshInterval` | `15 分钟`（允许 1 秒–24 小时；一个路由距离桶多久没有被查找过，维护流程就刷新它） |
| `RepublishInterval` | `30 分钟`（允许 1 秒–45 分钟） |
| `EnableNatTraversal` | `true`（向其他节点登记并打洞；无论是否开启都会为他人牵线） |
| `NatTraversalTimeout` | `5 秒` |
| `NatPollInterval` | `1 秒` |
| `NatRegistrationLifetime` | `30 秒`（至少覆盖三个轮询间隔） |
| `NatKeepAliveInterval` | `15 秒`（允许 50 毫秒–25 秒；打洞路由空闲多久后发送保活 Ping） |
| `MaxNatRegistrations` | `256`（托管的穿透登记与保留的直连路径各自的上限） |
| `MaxTraversalNodes` | `4`（允许 1–16） |
| `Logger` | `NullLogger.Instance` |

### 值类型与契约

| 类型 | 主要成员 |
| --- | --- |
| `DHTIdentity` | `DHTIdentity()`、`DHTIdentity(ReadOnlySpan<byte> seed)`、`NodeId`、`PublicKey`、`ExportSeed()`、`ExportSeed(Span<byte>)`、`IdentityWork`、`Create(int workBits, CancellationToken)` |
| `DHTManifest` | 描述内容：`InfoHash`、`Length`、`BlockSize`、`BlockCount`、`MerkleRoot`、`BlockLength(int)`、`Encoded`、`ToBytes()`、`Parse(ReadOnlySpan<byte>)`、`DHTManifest(long length, int blockSize, string merkleRoot)` |
| `DHTDownload` | 进行中的下载：`Manifest`、`BlockCount`、`CompletedBlocks`、`Completion`、`ExportStateAsync(CancellationToken)`、`DisposeAsync()` |
| `DHTContact` | 签名联系人：`NodeId`、`Hints`、`IdentityWork`、`Sequence`、`ExpiresAt`、`IsExpired`、`Encoded`、`Create(...)`、`Parse(ReadOnlyMemory<byte>)`、`SameAdvertisement(DHTContact)` |
| `DHTPeer` | 联系人配上为它观测到的端点：`Contact`、`Endpoints`、联系人的各成员、`DHTPeer(DHTContact, IReadOnlyList<DHTEndpoint>)`、`Observed(DHTContact, DHTTransport, IPEndPoint)`、`Create(DHTIdentity, IPAddress, int tcpPort, int udpPort)`、`WithContact`、`WithEndpoint`、`Merge`、`SameEndpoints`、`WasObservedAt`、`Write`、`Read` |
| `DHTTraversalNode` | 提示中指明的、能够引荐其登记者的节点：`NodeId`、`Endpoints`、`FromPeer(DHTPeer)` |
| `DHTEndpoint` | 被观测到的端点：`DHTEndpoint(IPAddress, int tcpPort, int udpPort)`、`Observed(DHTTransport, IPEndPoint)`、`Address`、`TcpPort`、`UdpPort`、`Port(DHTTransport)`、`ToIPEndPoint(DHTTransport)`、`Merge`、`Write`、`Read` |
| `IDHTContentStore` | `PutAsync(string blockHash, ReadOnlyMemory<byte>, CancellationToken)`、`GetAsync(string blockHash, CancellationToken)` |
| `IDHTContentFallback` | `TryAcquireAsync(string infoHash, CancellationToken)`；在本地尚无被请求内容时按需取得该内容 |
| `MemoryDHTContentStore` | `MemoryDHTContentStore(long capacity = 64 MiB, int maxEntries = 65536)` |
| `IDHTRoutingTable` | `Initialize(string localNodeId, int bucketSize)`、`Observe(DHTContact, DHTEndpoint? observed)`、`ReportFailure(string nodeId)`、`Closest(string routingId, int count)` |
| `KademliaDHTRoutingTable` | `KademliaDHTRoutingTable(int maxPerNetworkInBucket = 2, int maxPerNetwork = 10)`；默认路由表，256 个 XOR 距离桶，带按网络限额 |
| `IDHTRouteSelector` | `SelectDirectRoutes(DHTPeer, DHTRouteContext)`、`SelectTraversalNodes(DHTPeer, IReadOnlyList<DHTTraversalNode> registeredTraversalNodes, DHTRouteContext)` |
| `DefaultDHTRouteSelector` | 默认路径选择，见[自定义选路](#自定义选路) |
| `DHTRouteContext` | `PreferredTransport`、`AlternateTransport`、`NatTraversalEnabled`、`GetPeerStatistics(string)`、`PacketLossRate(string)`、`PacketLossRate(string, DHTDirectRoute)` |
| `DHTPeerStatistics` | `NodeId`、`SentPackets`、`LostPackets`、`PacketLossRate`、`LastUpdated`、`Routes`、`GetRoute(IPEndPoint, DHTTransport)` |
| `DHTRouteStatistics` | `Endpoint`、`Transport`、`SentPackets`、`LostPackets`、`PacketLossRate`、`LastUpdated` |
| `DHTDirectRoute` | `Endpoint`、`Transport` |
| `DHTTransport` | `Tcp`、`Udp` |

## 用协议 API 实现自己的节点

`MajDHTNode` 只是 MajDHT v2 协议的一种实现，并非必须使用。它用来参与协议的所有类型
都是公开的，因此应用可以自行编写参与者——无论是最小化的客户端、专用的索引节点，还是
节点逻辑的移植——并与参考节点互通。线格式由 [PROTOCOL.zh-CN.md](PROTOCOL.zh-CN.md)
定义；下表中的类型实现了该格式，并且正是参考节点自身使用的同一份代码，因此自定义节点
对消息的编码与校验方式与参考实现完全一致。[IMPLEMENTING.zh-CN.md](IMPLEMENTING.zh-CN.md)
详细说明了协议的行为与流程、每个公开类型的含义、如何通过构造函数扩展 `MajDHTNode`，
以及如何一步步实现一个独立的节点。

| 类型（除注明外位于 `MajDHTNetwork.Protocol`） | 用途 |
| --- | --- |
| `Wire` | 基于池化缓冲区的规范编码器与零拷贝解码器：`PutByte`/`Byte`、`PutLong`/`Long`、`Put`/`Bytes(limit)`、`PutText`/`Text(limit)`、`PutRaw`、`PutDigest`/`Digest`、`Tag`、`End`、`WrittenMemory`、`ToArray`、`MaxPacket`。 |
| `Operation` | 操作字节：`Ping`、`Find`、`Announce`、`Block`、`Have`、`Traversal`、`Punch`、`Hello`；响应置位第 7 位。 |
| `Packet` | 一条请求或响应：`Packet(sender, requestId, kind, body)`、`Seal(identity, recipient)`、`SealHello(identity)`、`Open(identity, envelope)`、`Sender`、`RequestId`、`Kind`、`Body`、`RequestIdLength`。 |
| `ResponseStatus` | 每个响应体的状态包装：`WriteSuccess`、`WriteRejection`、`ReadResult`（对方拒绝时抛出 `RequestRejectedException`）。 |
| `FindMessage`、`FindMode`、`FindRequest`、`FindResponse`、`PeerList` | Find 请求与结果的编解码，对等节点列表有界且逐个独立校验，每一项都是签名联系人加上应答方观测到的端点。 |
| `AnnounceMessage`、`LeaveMessage`、`HaveMessage`、`HaveMode`、`HaveRequest`、`HaveResponse`、`SwarmChanges`、`Bitfield` | Announce、Leave 与 Have 的编解码；`HaveMessage.ReadResponse` 核对清单与所请求的 infohash、位图与清单是否一致。 |
| `BlockMessage`、`BlockRequest`、`BlockResponse` | Block 的编解码；`BlockMessage.ReadResponse` 按请求方的清单校验块长度、位置与 Merkle 证明。 |
| `TraversalMessage`、`TraversalAction`、`TraversalIntroduction`、`PunchMessage`、`ObservedEndpoint` | 登记、引荐与打洞的编解码，用于穿过 NAT 建立直连。 |
| `MerkleTree` | 带域分隔的叶子与父节点哈希：`Leaf`、`AppendLeaf`、`Root`、`Count`、`LeafId`、`WriteProof`、`Proof`、`Verify`、`VerifyLocal`；`MerkleTree(DHTManifest)` 从空树开始，用 `Add` 逐块学习。 |
| `Crypto` | `Hash`、`HashPrefixed`、`Hex`、`HexTo`、`ParseHash`、`IsHash`、`AsciiEquals`、`Random`、`Fill`、`Shuffle`、`Verify`、`Hkdf`，以及摘要、协商密钥、nonce 与标签长度常量。 |
| `IdentityPuzzle` | Argon2id 身份工作量：`Evaluate`、`Work`、`Remember`、`Search` 及其参数。 |
| `ProtocolTags`、`NetworkScope`、`XorDistanceComparer` | 规范标签、地址作用域与网络前缀规则、XOR 距离排序。 |
| `OwnedMemory`、`OwnedPacket`、`PooledBuffer` | 接收信封所借用的池化帧的所有权。 |
| `MajDHTNetwork.Transport.SocketTransport`、`DHTEnvelopeHandler`、`TransmissionCounter` | TCP 分帧、UDP Cookie 与重试、监听器与会话：`SocketTransport(options, handler)`、`Bind`、`Run`、`ExchangeAtAsync`、`PunchAsync`、`TcpPort`、`UdpPort`、`PortFor`、`Stop`、`DisposeAsync`。 |
| `DHTContact`、`DHTPeer`、`DHTEndpoint`、`DHTManifest`、`DHTIdentity`、`DHTNodeOptions`（根命名空间） | `DHTContact.Create`、`Parse`、`Encoded`、`NodeHash`、`SigningKey`、`AgreementKey`、`SameAdvertisement`；`DHTPeer.Write`、`Read`、`Observed`；`DHTEndpoint.Write`、`Read`；`DHTManifest.Encoded`、`Parse`；`DHTIdentity.Sign`、`SignTo`、`AgreementPublicKey`、`NodeHash`、`NextSequence`；`DHTNodeOptions.Snapshot`。 |

节点实现通过 `DHTEnvelopeHandler` 接收信封，用 `Packet.Open` 打开，用对应操作的编解码器
读取请求体，把结果连同 `ResponseStatus` 包装写入一个 `Wire`，再把回复封装给已认证的发送
方。处理器的任务完成后传输层会释放接收帧，因此需要保留的请求内容必须复制。发送请求使用
`Packet.Seal` 与 `SocketTransport.ExchangeAtAsync`；调用方在读取结果前须校验响应的发送方、
操作与请求标识符。本文档描述的身份工作量、重放缓存、路由准入、配额与 Sybil 策略属于节点
策略而非编解码：自定义节点需要自行实施。

```csharp
using System;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using MajDHTNetwork;
using MajDHTNetwork.Protocol;
using MajDHTNetwork.Transport;

#nullable enable

// 一个只应答 Ping 与 Hello、不提供其他服务的参与者。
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

测试工程中的 `MinimalProtocolNode` 是一个仅基于这组 API 的完整示例：它提供一个文件、
索引他人的发布通告、从参考节点下载，也能被参考节点发现并下载。

## infohash 与完整性

`DHTIdentity` 持有一个 32 字节的秘密种子。用先前保存的 `ExportSeed()` 构造它，即可在重启后保留节点 ID。
调用方必须借助应用自身的存储层安全持久化这个秘密。签名联系人只包含公开材料。身份用于认证节点，而不是它
发布的内容。

`DHTManifest` 描述内容：长度、块大小以及各数据块的 Merkle 根。清单编码的 SHA-256 就是 **infohash**，即 64 个
小写十六进制字符；它标识内容，并决定由哪些节点保存其宣告。相同的字节在相同的块大小下总是得到相同的
infohash，与由谁发布无关。

接收方先按 infohash 核对清单，再在写入每个块之前校验其精确长度与 Merkle 位置，因此既不需要信任其他节点，也
不需要完整文件的哈希。节点在提供数据块之前会再次校验自己的内容存储。**infohash 本身必须来自可信渠道**，
例如应用服务器、签名列表或配置文件：谁决定了 infohash，谁就决定了内容。

### 名称、更新与下架

网络中没有名称，也没有版本。需要它们的应用应自行维护名称到 infohash 的映射并认证该映射。更新文件时，发布
新内容并分发新的 infohash；旧 infohash 仍然代表旧内容。

`StopProviding(infoHash)` 使本节点停止提供和宣告某内容，并在后台告知最近交换过数据块的节点；其他节点会在一小时内
忘记它的宣告。没有办法从整个网络中撤下内容：与 BitTorrent 相同，其他节点会继续保留并提供自己的副本。

### 提供已有内容

`ImportContentAsync(manifest, stream)` 读取本地副本（例如跨重启保留的文件），按清单校验后开始提供并宣告本
节点，整个过程无需下载。`PublishAsync(manifest, leaves)` 则用持久化的 Merkle 叶子为内容存储中已有的数据块做
同样的事，不读取它们（见[批量发布](#批量发布)）。用 `manifest.ToBytes()` 持久化清单，用
`DHTManifest.Parse` 恢复。

构造节点时传入 `IDHTContentFallback` 后，每当有节点请求本地没有提供的 infohash，本节点都会询问它；回退实现
可以导入本地副本或下载文件，之后请求即得到应答。请求只在自身超时内等待，因此回退实现应限制等待时间、让较长
的工作在后台继续，否则对方会转向其他节点。**任何节点都能请求任意 infohash**，因此实现在做任何工作之前，必须
先廉价地拒绝自己不认识的 infohash。实现还必须线程安全，并应合并同一内容的并发请求。

## 下载

`DownloadAsync(infoHash, stream)` 找到 swarm、取得清单，并同时向多个节点请求数据块。数据块会以任意顺序到达，
因此目标流必须可写且**可定位**；内容从流的当前位置开始写入，结束后位置在内容末尾。没有节点能提供清单时抛出
`IOException`。

- **边下边传。** 节点在下载开始时宣告自己，每个数据块一经校验并存储就对外提供。下载失败或取消后不再提供该
  内容。
- **稀缺优先。** 优先请求拥有者最少的数据块，数量相同时随机选择。所有可获得的块都已请求后，再向第二个节点
  重复请求最后几块，使慢节点不会拖延收尾。
- **选择节点。** 总共最多有 `MaxConcurrentBlockRequests` 个数据块在途，每个节点最多
  `MaxBlockRequestsPerPeer` 个。在有空闲名额的节点中，优先选择测得丢包率更低、在途请求更少、失败次数更少的。
  TCP 的一条连接同一时间只承载一个请求，因此并行主要来自同时使用多个节点。
- **节点交换。** 与 BitTorrent 一样，swarm 中的节点会互相告知最近接触过的节点，因此下载也能找到查找未返回的节点。
  参与下载的节点会因此被告诉别人；只调用 `GetManifestAsync` 的节点不会。被介绍的节点只用于本次下载，亲自应答过
  本节点之后才会进入路由表。节点之间也会互相告知谁已离开或不再应答，避免别人继续尝试。
- **错误与失联的节点。** 发送过错误数据块的节点在本次下载中不再使用。拒绝过三个块或无法访问的节点会被移除，
  直到再次被发现。
- **等待。** 每隔 `HaveRefreshInterval` 向不完整的节点询问新的块，每隔 `PeerRefreshInterval` 查找更多节点。
  `DownloadStallTimeout` 内没有收到任何数据块时，以 `IOException` 失败。

同一节点同一时间只能下载一次同一个 infohash，重复下载会抛出 `InvalidOperationException`。

除 `MaxConcurrentRequests` 外没有上传限制，也没有 BitTorrent 的 choking 或 tit-for-tat。

### 从已知节点开始

如果应用知道某些节点在哪里监听（例如链接中随 infohash 一起带有它们的地址），可以把最多十六个端点交给
`StartDownload`：

```csharp
await using var download = node.StartDownload(infoHash, file, initialPeers: new[] { new IPEndPoint(address, port) });
var manifest = await download.Completion;
```

节点在查找 DHT 的同时联系它们，谁先应答就先用谁。即使本节点不认识其他任何节点、也没有引导端点，只要有一个可访问
的节点就够了，因为 swarm 中的节点会互相介绍。它不必拥有全部数据块，也不必事先知道其身份：内容由 infohash 认证。
端点必须是单播 IP 地址加端口，两种传输都会在该端口尝试；域名请自行解析。没有应答的端点不会拖慢下载。只要给出的
节点没有参与下载，本节点就每隔 `PeerRefreshInterval` 再次尝试其端点；下载没有任何节点时，间隔改为
`HaveRefreshInterval`。

这不会取代 DHT，后者仍同时运行；应答过的节点也会照常进入路由表。

### 进度与断点续传

`StartDownload` 在后台下载。导出其状态并与目标文件一起保存，之后把两者交给 `StartDownload` 即可继续：

```csharp
await using (var download = node.StartDownload(infoHash, file))
{
    // 期间可显示 download.CompletedBlocks / download.BlockCount。
    await Task.WhenAny(download.Completion, stopRequested);
    if (!download.Completion.IsCompletedSuccessfully && download.Manifest != null)
    {
        await SaveStateAsync(await download.ExportStateAsync());
    }
}

// 之后以可读写方式重新打开同一文件，并停在同一起始位置：
await using var resumed = node.StartDownload(infoHash, file, await LoadStateAsync());
var manifest = await resumed.Completion;
```

`ExportStateAsync` 会先刷新目标流，因此状态中不会出现尚未写入的块；下载进行中与结束后都可以调用，只要流仍然
打开。若要应对崩溃，请定期导出。状态不含内容，每个数据块约占 32 到 64 字节。

状态还记录最多十六个节点最近在哪里应答过本次下载，只能经打洞到达的节点除外。恢复下载时会像对待 `initialPeers`
中的端点那样联系它们（后者优先），因此没有 DHT 也能继续。除这些端点外，状态的全部内容都由 infohash 认证；端点
只附有摘要，能发现意外损坏，不能发现篡改。请把状态存放在他人既不能修改也不能读取的位置：能修改它的人可以决定你的
节点联系谁，而且其中含有其他节点的 IP 地址。

恢复时流还必须可读，并停在内容的起始位置。节点会读回状态中列出的块，校验后立即提供其中完好的，只下载缺失或
被改动的。状态损坏、属于其他 infohash 或采用旧版本格式时，`StartDownload` 抛出 `InvalidDataException`，此时请不带状态重新
开始。

需要自行管理传输的应用可以组合使用 `GetManifestAsync`、`FindPeersAsync` 与 `ReadBlockAsync`：

```csharp
var block = await downloader.ReadBlockAsync(manifest, peer, 0, cancellationToken);
```

### 节点统计

节点在整个生命周期内，按节点以及按路径（端点与传输）记录发出的请求传输次数，以及在单次尝试
超时前没有收到响应的次数。每次 UDP 重传和每次 TCP 尝试都会计入；打洞探测不计入。
`GetPeerStatistics(nodeId)` 与 `PeerStatistics` 返回不可变的
`DHTPeerStatistics` 快照，其中 `PacketLossRate` 为 `LostPackets / SentPackets`，按路径的明细见
`Routes` 与 `GetRoute(endpoint, transport)`。最多保留 4,096 个节点、每个节点 16 条路径，超出时
淘汰最久未更新的条目。选路与下载调度都会使用这些丢包率。

## 加密

每个请求与响应都使用全新的临时 X25519 协商、HKDF-SHA256 与 ChaCha20-Poly1305，并用
Ed25519 签名覆盖信封转录与明文。接收方的签名联系人会把其长期协商公钥绑定到节点身份。随机
请求 ID、操作、接收方、版本与发送方都会参与认证。响应必须匹配预期的最终节点、操作与
128 位请求 ID。消息允许最多两分钟时钟偏移；请同步节点时钟。

本设计面向长期接收方密钥加密，**不提供**针对身份种子日后泄露的完全前向保密。发送方使用
全新的临时密钥也不会改变这一性质。本实现尚未经过独立的密码学审计。

当直连失败时，节点请求第三个节点引入一条 TCP 或 UDP 直连路径（见
[TCP、UDP 与 NAT 穿透](#tcpudp-与-nat-穿透)），再经该路径发送请求。任何第三方节点都不会收到请求或
响应，即使是加密形式；它只会得知哪些节点想要互连以及它们的端点。这不是匿名路由。

## 引导与发现

任何运行中的节点都可以充当引导节点。不存在特权引导角色、中心目录或内置硬编码服务器。把已知
节点的端点列在 `DHTNodeOptions.BootstrapEndpoints` 中：`StartAsync` 会在后台联系它们，
路由表为空时维护流程会重试，`BootstrapAsync` 则显式联系它们并返回作出应答的端点数量。每个
端点对一个签名的 Hello 请求作出应答，返回自己的签名联系人。引导只负责
引入已知联系人，随后由有界的迭代 XOR 距离查找发现更多节点。离线节点可以在本地发布；等有节点
可用后，`AnnounceAsync` 或自动维护会宣告其内容。即使没有任何其他节点接受宣告，发布也会返回清单，
并通过可选日志上报一条警告。

`AddPeerAsync(endpoint, preferredTransport)` 对运行时得到的单个端点做同样的事，例如用户输入的
地址或应用通过自己的渠道收到的地址：先通过指定的传输发送 Hello（为 null 时使用节点的
`PreferredTransport`），若无应答再在同一端口上尝试另一种传输，准入作出应答的节点并向其登记以便引荐，
随后发现邻居，并以作出应答的端点返回该节点。两种传输都无应答时抛出
`IOException`。

端点并不标识某个节点：在配置或手动添加的端点上作出应答的任何一方都会成为第一个联系人。请只从
可信来源配置引导端点和添加节点。

一次查找沿多条路径进行，每条路径保持 `LookupParallelism` 个在途查询。沉默满一秒的节点不再阻碍所在路径，但迟到
的应答仍然有效，因此路由表中少数不可达的节点只会使查找多花约一秒，而不是耗尽它们的全部请求超时。

### 持久化路由表

`ExportRoutingTable()` 返回一份小型快照，包含当前路由联系人的身份与被观测到的端点，按离本节点由近
到远排列；它在节点启动前和停止后都可以调用，本库自身从不把它写到任何地方。重启后，在运行中的节点上
调用 `RestoreRoutingTableAsync(snapshot)`：它向每个保存的端点发送 Hello（同时最多联系十六个
联系人），准入仍以保存的身份作出应答的节点，在启用 NAT 穿透时向其中最先应答的
节点登记，然后发现当前的邻居，并返回准入的联系人数量。不再应答的端点，或者现在以另一身份应答的端点，都会被跳过，
因此一份过期快照只会耗费几次请求超时。格式错误的快照会抛出 `InvalidDataException`。联系人租约
最多一天，所以快照保存的是端点而不是签名联系人。恢复与引导可以同时使用：同时拥有快照和引导
端点的节点会联系两者。

### 批量发布

多个发布会并发地读取、哈希并存储各自的流。每次宣告先查找 infohash 附近的节点，再并行向它们发送 Announce
请求。宣告按槽位准入，使其请求连同其他工作一起不超过 `MaxConcurrentRequests` 个出站交换。同时进行的宣告数量为
`MaxConcurrentRequests` 除以 `DisjointLookupPaths` 与 `LookupParallelism` 的乘积，默认值下为三；需要更多时请调高
`MaxConcurrentRequests`。

其他节点在一小时后就会忘记一次宣告。因此节点每个 `MaintenanceInterval` 启动一轮重新宣告（上一轮仍在进行时不
启动），只纳入上次宣告已满 `RepublishInterval`（默认 30 分钟）的内容，所以长时间的批量发布期间不会重复刚做过的
宣告。只要有发布、导入或显式宣告正在等待或占用槽位，以及最后一个结束后的一秒内，这一轮都会让路，不启动任何
重新宣告。上次被接受的宣告满 45 分钟的内容不再让路；一轮中最接近这一时限的内容先处理，等待期间已被宣告过的
内容会被跳过。这一轮与维护循环分开运行，维护循环照常续签联系人并清理索引。本节点的提示变化时，会在五秒后
重新宣告全部内容。对 35,000 个文件而言，默认的 `RepublishInterval` 每秒约需 20 次重新宣告。

拥有大量文件的发布者在重启后不必再次读取它们。除了数据块本身，节点提供一个文件所需的只有它的清单与叶子：
`MerkleTree.Leaf` 计算出的 32 字节块摘要，按块顺序拼接。把数据块保存在持久化的 `IDHTContentStore` 中，并同时
持久化这两者的应用，可以用 `PublishAsync(manifest, leaves)` 恢复提供，它不读取内容。它会把叶子与清单的块数和
Merkle 根核对，但不检查数据块是否存在。之后发现缺失或被改动的数据块不再对外提供，直到内容被重新发布或导入。

`ListenAddresses` 接受一个地址，或者一个 IPv4 地址加一个 IPv6 地址，以便在相同的配置端口上
双栈监听；允许使用通配地址。支持任意 TCP/UDP 端口、相同或不同的 TCP/UDP 端口号，TCP 与
UDP 监听器也可以独立启用。签名联系人从不写明节点自己的端点：每个节点都从监听端口发送，因此与它
通信的节点会观测到它能被访问的位置，为每个联系人保留最多四个被观测到的地址及其 TCP 与 UDP 端口，
并在推荐时一并传递。`LocalPeer` 把本地联系人与监听端点配对，用于交给同一主机上的另一个进程。
出站请求按从新到旧的观测顺序尝试目标被观测到的端点，每个端点都先用首选传输，再用另一种传输。
主机名、外部 STUN 服务器与 UPnP 不在本库范围内。

### Sybil 抵御

开放的 DHT 无法阻止一方创建大量身份，但 MajDHT 会提高其成本并限制其影响范围：

- **身份工作量。** 身份的 `IdentityWork` 是对其节点摘要做内存困难的 Argon2id 哈希（1 MiB）后的前导
  零位数。这里没有独立的 nonce：工作量属于密钥本身，因此创建身份就是不断生成密钥直到某个合格；
  想把节点 ID 刷到某个 infohash 附近，每个候选密钥都要付出一次完整的谜题成本。节点自身的身份必须达到
  `IdentityWorkBits`（默认 12，一次性耗时数秒到数十秒，并随种子持久保存），节点也会拒绝低于该值的
  请求、响应、推荐联系人与引入。每个身份在一个进程内只计算一次；每秒最多计算 128 个未知
  身份，因此大量新身份的洪泛无法耗尽 CPU。同一网络的所有节点必须使用相同的值。
- **经验证的准入。** 联系人只会在本节点自己观测到的端点上进入路由表：应答了请求的那个端点，或者
  入站请求的源——前提是发送方随后应答了发往该源的 Ping，同时最多 16 次验证、每个源网络每分钟最多
  八次。已知节点从新的源发来请求时（例如换端口重启之后），会在该源重新验证并学到它的新端点。
  被推荐的端点只会被尝试，绝不凭推荐方的一句话准入。只能经打洞路径访问的
  节点可以使用，但不会推荐给其他节点。
- **网络多样性。** 路由表中同一 IPv4 /24 或 IPv6 /32 在每个桶内最多两个联系人、整张表最多十个；
  节点为每个 infohash 最多保存 64 个节点，按观测到的源地址，同一网络最多三个。回环、私有与链路本地地址
  不受限，局域网可以照常工作。
- **随机化选择。** 查找返回 swarm 中的随机节点，节点也随机选择路由表中的节点登记以便引荐，因此靠近目标刷出的
  身份无法稳定地占据这些位置。
- **不相交查找。** 每次查找沿 `DisjointLookupPaths` 条路径进行，各路径从不查询同一节点，并各自
  分得 `MaxLookupQueries` 的一部分，最后合并结果。Sybil 推荐可以耗尽它占据的路径，但只要有一条
  诚实路径找到了某个节点，结果中就仍会有它。

## TCP、UDP 与 NAT 穿透

NAT 之后的节点无需任何配置，本库也不对它们分类：节点无法直接访问时不会应答，由此即可得知。此时会尝试打洞，任何
第三个节点都可以充当 **Traversal** 节点。它知道向自己登记的节点被观测到的 TCP 与 UDP 端点，并把其中两个互相引荐，
使双方同时向对方发送数据包。它从不中继流量。

每个节点都向自己的引导节点保持登记；有效会话少于两个时，再向路由表中的随机节点登记。它的签名联系人把其中最多
三个列为提示，使请求方知道谁能引荐它。登记方从监听端口发送，对方则观测每个已认证请求的实际源地址与端口。登记
每秒刷新一次，同时取回待处理的引荐。无法直连某个节点的请求方，会在请求引荐之前即时向被提示的节点登记，这不占用
`MaxTraversalNodes` 名额。下载会自动完成这一切，应用也可以针对指定的传输显式进行：

```csharp
await provider.RegisterTraversalAsync(traversalPeer, cancellationToken);
var connected = await downloader.TryPunchAsync(providerPeer, traversalPeer,
    DHTTransport.Udp, cancellationToken);
```

用 `DHTTransport.Tcp` 请求 TCP 同时打开。Traversal 节点分发双方观测到的端点以及一个随机、会过期的
128 位票据。每个节点都从自己绑定的监听端口发起探测。有效的直连探测必须匹配票据、节点身份、
传输与观测端点；此后普通请求便走已认证的直连路由。TCP 会保留已建立的连接以服务后续请求。
即使 Traversal 节点离线，已成功的直连传输仍可继续。打洞路由有效期间，双方都会保持它畅通：路由空闲约
`NatKeepAliveInterval`（默认 15 秒）后，双方各自经它发送一个已认证的 Ping，使 NAT 映射、防火墙状态与
TCP 会话不会在两次传输之间过期。连续两次不响应保活的路由会被丢弃，下一个请求随即重新选路。
会话循环、保活与未完成的探测会在 `StopAsync` 期间排空。

打洞要求被穿透的传输存在本地监听器，因为出站探测必须复用该监听器的端口。将
`EnableNatTraversal` 设为 `false` 可关闭登记与打洞；节点仍会在登记配额内为他人牵线。默认值为：五秒穿透预算、
一秒轮询间隔、30 秒租约、每个客户端最多保持四个 Traversal 节点、每个节点托管最多 256 个登记。
引入队列以 `MaxConcurrentRequests` 为界，活跃票据数量上限为该值的四倍。查找与宣告从不打洞，因为其他节点可以
代为应答。

位于端点相关映射（对称 NAT）之后的节点无法被打洞，因为它访问每个目的端点时使用不同的端口。若请求方能接受来自
任意端口的数据包，同样的引荐会让该节点**反向连接**：由它主动连接请求方。请求方只在身份、票据、传输与地址都与引荐
一致时，才接受意料之外的源端口；随后向该来源回发自己的探测，得到对方应答后才使用这条路径，因此重放的探测既不能
引导流量，也不能劫持路由。

这是尽力而为的穿透：端点相关的 NAT 映射、被阻断的 UDP、拒绝同时打开的 TCP 协议栈或防火墙、
以及路由器策略都可能阻止直连。若经某个 Traversal 节点打洞失败，或打洞成功但随后的请求
失败，请求方会改用另一种传输，再尝试下一个 Traversal 节点。都无法打通可用路径时，下载改用其他节点继续：**在两个
方向上都无法直连或打洞的两个节点不能通信**，常见于双方都位于对称 NAT 之后的情形。它们只能从自己可达的其他节点
获取内容，因此网络中应当有一些开放端口的节点。要开放端口，只需在路由器上转发它，并把 `TcpPort` 与 `UdpPort` 设为
该端口，不需要其他配置。

## 自定义选路

构建节点时可以替换两类选路决策：

```csharp
await using var node = new MajDHTNode(options, identity, store,
    routingTable: new KademliaDHTRoutingTable(), routeSelector: new MyRouteSelector());
```

- **`IDHTRoutingTable`** 决定把哪些已认证联系人保留为查找跳点，以及哪些对等节点（连同被观测到的
  端点）作为离目标最近的节点返回。节点只会调用一次 `Initialize`，因此每个节点都要传入新的路由表。
  节点只把已认证的联系人交给 `Observe`，同时传入本节点与该联系人交换过已认证数据包的端点；
  仅刷新已知联系人时传入 null。节点不应答时调用 `ReportFailure`，并丢弃 `Closest`
  返回的过期、重复以及本节点自身的条目。默认的 `KademliaDHTRoutingTable` 维护 256 个 XOR
  距离桶，每桶最多 `BucketSize` 个联系人；联系人连续失败三次后被移除，桶满时只替换有失败记录的联系人，
  并为每桶另外保留同样数量的已验证联系人，用来填补空出的位置；新的观测会合并进联系人的端点；同一公网网络在每个桶中最多两个、整张表最多十个。
- **`IDHTRouteSelector`** 决定如何访问目标节点。它返回按顺序排列的直连尝试（端点与传输），
  以及直连全部失败后依次经哪些 Traversal 节点打洞。`DHTRouteContext` 提供首选传输、是否启用 NAT 穿透以及丢包统计。
  同一个路径选择实现可以在多个节点间共享。

`DefaultDHTRouteSelector` 按从新到旧的观测顺序拨打目标被观测到的端点。随后先经目标提示的 Traversal 节点打洞，
再经本节点自己登记过的节点打洞。在上述每一层内，测得丢包率更低的路径与 Traversal 节点排在前面；未尝试过的路径按无丢包
计算，丢包率相同时保持首选传输与路由顺序在前。自定义的路径选择可以通过
`DHTRouteContext.GetPeerStatistics` 与 `DHTRouteContext.PacketLossRate` 读取同样的测量结果。

两种实现都必须线程安全、快速返回，并且不得进行网络 I/O。路径只是尝试，而非信任决策：无论经由
哪条路径，每个响应都会按目标身份进行认证。经打洞或托管的穿透登记得到的已认证路径
总是先于所选的直连路径尝试。节点最多尝试十六条直连路径和三十二个 Traversal 节点，并跳过其中的本节点与目标
本身。

## 存储、配额与生命周期

`IDHTContentStore` 以域分隔的 Merkle 叶子哈希为键存放原始数据块。实现必须线程安全、遵守
取消请求，并保持稳定的读取快照。如果实现会在返回后继续持有数据，`PutAsync` 必须复制输入。
即使使用自定义存储，节点也会独立校验从存储读回的数据。

默认的 `MemoryDHTContentStore` 是上限为 64 MiB、65,536 条目的 LRU 缓存。它会淘汰旧块，
被淘汰的块不再对外提供。若需要持久发布或文件大于该缓存，请提供应用自有的持久化存储。
在 MajdataPlay 宿主中，可用 `MajdataPlay.IO.Storage.FileSystem` 实现它。本库只使用
`System.IO.Stream` 与内存流；从不使用 `System.IO.File`、`System.IO.Directory` 或
`FileStream` 访问文件系统。请通过既有门面打开应用流，例如
`FileSystem.File.Open(sourceLocation).OpenRead()`，再交给节点。仅持久化数据块并不能恢复
内存中正在提供的内容列表：进程重启后需要重新导入（见[提供已有内容](#提供已有内容)）。

其他默认值包括：256 个距离桶、每桶八个节点、三次并行查找查询、每次查找查询 64 个节点、
32 个并发入站处理、1,024 个 swarm（每个最多 64 个节点）、本地内容的 Merkle 叶子
总数 131,072（`MaxLocalLeaves`）。可配置的文件上限为最多 1 GiB，一份清单最多描述 262,144 个数据块；使用较小数据块时可能先触及叶子配额。所有加密
信封上限为 60,000 字节。16 KiB 的默认块与 32 KiB 的最大块为证明与嵌套加密留出余量。较大的
UDP 数据报依赖 IP 分片；丢包会重传整个请求。本库没有 MTU 感知的应用层分片、拥塞控制、流式
多路复用或带宽调度。数据报分片不适用时请使用 TCP。

UDP 在处理请求前必须先通过无状态源地址 Cookie 校验。固定 69 字节的 hello 与 challenge
不会放大流量；Cookie 绑定源 IP、源端口、完整密文以及一个较短的服务端时间窗口。请求使用有界
重试，节点会在有界的两分钟回复缓存中合并重复的已认证请求 ID。这能限制反射与内存分配滥用，
但无法让公开端点免疫流量洪泛。

`StartAsync` 只绑定一次监听器，其可选令牌是生命周期令牌。`StopAsync`、`DisposeAsync` 与
`Dispose` 是幂等的，会取消出站套接字工作并排空入站处理器与维护流程。已停止的实例不能重启。
节点停止前会先告知最近一起共享内容的节点，使它们不再把别人引向自己；这最多花费一秒，没有这样的节点时不花时间，
取消生命周期令牌则会跳过它。在异步宿主中请使用异步释放。公共操作会把显式取消与节点生命周期关联起来。调用方的流以及传入
的身份/存储仍归调用方所有。忽略取消令牌的自定义存储或流可能延迟关闭。

下载成功意味着每个数据块都已校验并写入。失败可能留下部分输出与缓存块；请借助 `FileSystem`
使用暂存文件，只在任务成功后再提交，或将其与导出的状态一起保留以便续传。节点不会代替调用方做原子文件替换。

## 日志

`DHTNodeOptions.Logger` 接受标准的 `Microsoft.Extensions.Logging.ILogger`，默认值为
`NullLogger.Instance`。传入宿主创建的日志器，例如来自
`ILoggerFactory.CreateLogger<MajDHTNode>()` 的实例。日志器及其提供程序归宿主所有。节点各
服务会发出带有稳定事件 ID 与 Network 上下文的结构化 Debug/Information/Warning/Error
事件。缓存的 `LoggerMessage.Define` 委托可在禁用路径上避免格式化与装箱。日志调用可能来自
后台线程。提供程序抛出的异常会被隔离，不影响节点清理。诊断字段包含失败类型，但不会复制私有
的异常消息、密钥、种子或文件路径。

## 内存所有权与内存分配

`DHTIdentity(ReadOnlySpan<byte>)`、`DHTIdentity.PublicKey`、
`DHTIdentity.ExportSeed(Span<byte>)`、`DHTManifest.Parse(ReadOnlySpan<byte>)` 与
`DHTManifest.Encoded` 让同步调用方避免复制。`ExportSeed()` 与 `ToBytes()` 仍是显式便利方法，返回独立数组。

异步传输使用 `ReadOnlyMemory<byte>`，因为 span 不能跨越 await 存活。`ReadBlockAsync` 返回
经过校验的只读数据块，只要结果被保留，其托管持有者就保持存活。默认存储写入时只复制一次，并
返回稳定的只读视图；淘汰不会让已有视图失效。调用方必须把返回的只读内存视为不可变。

内部的 `Packet` 是复制内存视图的只读值类型。借用的内存保持调用方管理的生命周期。打开信封时
**就地解密**：接收到的帧由接收方独占，其密文区域直接变为明文，解码后的包借用该帧，已消费的
信封不能再次打开，认证失败时该区域会被清零。每个包不再分配明文数组。持有可变状态、池化缓冲区、
身份或持久签名元数据的对象仍然是引用类型。

接收到的帧是**池化**的。TCP 读取循环与 UDP 接收循环把每一帧作为自有视图交给它的消费者，消费者
在复制或读完需要保留的内容后释放该帧：下载的数据块在存储复制完成、目标流接收完成后才释放其帧；
服务端的请求帧在处理程序返回后释放（因超时而被放弃的处理程序会保留其帧直到自身结束）；从帧中
解析出的联系人、清单与引入票据都会在帧归还池之前被复制。公共的 `ReadBlockAsync`
会在释放帧之前把远程数据块复制出来，因此池化内存绝不会作为公共结果逃逸。

本库面向对垃圾回收停顿敏感的宿主（例如 Unity 的 gameplay 线程）编写：

- 协议写入器与文件读取缓冲区使用清零的池化数组；读取器直接对既有内存切片，不产生逐字段数组。
  版本标签与标识符按字节比较，不再解码为字符串。密文直接写入池化的最终信封，签名就地写入，
  Merkle 树使用一整块连续节点缓冲区。证明校验使用栈空间。池化内存绝不会作为公共异步结果逃逸。
- SHA-256、带前缀的叶子哈希和认证加密器按线程缓存并在每次使用时重新初始化；HKDF-SHA256 完全
  在栈上运行，并已对照 RFC 5869 与提供程序的生成器验证；X25519 直接在原始标量上运行，秘密使用
  池化并清零的缓冲区；UDP cookie 的 HMAC 每个传输只创建一次。
- 已验证的联系人按其精确字节的摘要缓存，有界且检查过期，因此每个请求的发送方只需验证签名并分配
  一次。重放缓存以内联摘要为键，不再使用字符串。
- 重放缓存、路由副本、TCP 帧长度前缀、每数据块的下载状态和统计键都避免了逐请求的字符串、
  列表与地址解析。
- 接收到的 TCP 帧直接读入池化缓冲区；UDP 数据报落在每个套接字一份的可复用接收缓冲区中，只有
  有消费者的帧才被复制到池化缓冲区；每一帧都由其消费者释放，因此每个下载数据块原本分配的第三份
  32 KiB 副本不复存在。

剩余的每数据块开销主要来自所有权契约要求的两份 32 KiB 自有副本（重放缓存保留的已封装回复、
默认存储的副本），以及提供程序的 Ed25519 与 X25519 运算：在同一宿主上，一次签名约分配 1.9 KB，
一次验签约 6.5 KB，每次 X25519 运算约 1 KB，因此封装并打开一个信封在提供程序中约耗费 11 KB，
而在本库中约 1 KB。

在 Windows .NET 9 Release 测试宿主上测得的热身托管分配量：

| 工作负载 | 最初 | 上一轮 | 现在 |
| --- | ---: | ---: | ---: |
| 32 KiB 编解码往返 | 98,864 B/op | 96 B/op | 96 B/op |
| 32 KiB Merkle 叶子 | 33,048 B/op | 192 B/op | 56 B/op |
| 128 叶 Merkle 树 | 46,120 B/op | 8,576 B/op | 8,440 B/op |
| SHA-256 十六进制格式化 | 1,376 B/op | 152 B/op | 152 B/op |
| 32 KiB 加密包往返 | 700,807 B/op | 约 95,000 B/op | 约 46,000 B/op |
| 64 字节加密包往返 | — | — | 约 13,000 B/op |
| 经 TCP 端到端下载一个 32 KiB 数据块（两个节点合计） | 约 253,000 B/块 | 约 140,000 B/块 | 约 106,000 B/块 |
| 经 UDP 端到端下载一个 32 KiB 数据块（两个节点合计） | 约 256,000 B/块 | 约 142,000 B/块 | 约 108,000 B/块 |
| 已缓存的 32 KiB 数据块读取 | — | 0 B/op | 0 B/op |
| 被禁用的日志事件 | — | 0 B/op | 0 B/op |

端到端两行的“现在”改为在 macOS（Arm64）的 .NET 11 上测得。单操作行使用 `GC.GetAllocatedBytesForCurrentThread`；端到端行在两个回环节点之间完整下载一个
下载方未见过的文件，用 `GC.GetTotalAllocatedBytes` 统计，涵盖双方的请求封装、传输分帧、认证、
数据块校验与存储。所有测量都在测量前预热池与提供程序，不含原生分配与网络 I/O。它们是分配
回归基线，而不是吞吐量或跨运行时结论。端到端行中，“最初”列是该测试的首次测量；“上一轮”已经
就地解密，但每一帧仍然接收到一个新分配的数组中；“现在”则释放池化的帧，其 130,000 B/块的预算
会在帧副本重新出现时失败。

## 安全范围

- 接收方密钥是长期密钥，因此本协议**不提供**完全前向保密；身份种子泄露会暴露历史流量。
- 本实现**尚未**经过独立审计。
- 通信双方能看到彼此的端点，为它们牵线的节点能看到双方的端点。任何人都能查到哪些节点宣告过某个 infohash。这不是
  匿名路由。
- 任何节点都能宣告任意 infohash，也能把任意节点写入提示。这会让其他节点多一些失败的请求，但不能使它们接受错误的
  内容。宣告只登记在它到来的地址上，因此不能把 swarm 的流量引向第三方。
- 只有 infohash 以及由它认证的清单与 Merkle 证明具有权威性。应用必须从可信渠道取得 infohash，只从可信来源配置引导
  端点，并安全持久化身份种子。
- 某个 infohash 是否仍是最新版本由应用判断：网络中没有新旧或下架的概念。
- Hello 请求有签名但不加密。
- 被推荐的端点只是推荐方的主张，只会被尝试而不会被信任。
- Sybil 身份的成本被提高、影响被限制（见 [Sybil 抵御](#sybil-抵御)），但无法杜绝：拥有足够
  CPU 且掌握多个网络地址的攻击者仍可加入身份，并向他人隐瞒 swarm 中的节点。这影响可用性，不影响内容完整性。

## 测试与验证

测试工程引用真实的 `netstandard2.1` 类库，并运行真实的回环 TCP/UDP 套接字；测试清单与筛选
方式见[测试工程 README](src/MajDHTNetwork.Tests/README.md)。覆盖范围还包括在下载后搅动数组池、
验证池化帧只在消费者复制完毕后才被释放。

```powershell
dotnet test src/MajDHTNetwork.Tests/MajDHTNetwork.Tests.csproj --configuration Release
dotnet test src/MajDHTNetwork.Tests/MajDHTNetwork.Tests.csproj --configuration Release --filter 'Category=Allocation'
```

覆盖范围包括：协议测试向量与畸形输入、已认证信封与身份冒充、Merkle 几何与逐块填充的树、三节点发现与下载、越过
沉默节点的查找、双传输、IPv6 与双栈传输、端点引导、UDP 丢包/重放、穿透登记、打洞与反向连接、丢包统计与按丢包率
选路、稀缺优先调度、互相补全的节点、错误数据块、停滞与续传的下载、配额与生命周期限制，以及热身分配预算。

.NET Standard 只是 API 目标，并不代表已经成功集成 Unity、Mono、IL2CPP、Player、移动端、
NAT、WAN 或硬件。上述宿主与网络条件在部署前需要各自进行验证。

## 打包与分发

包 ID、程序集名称与公共根命名空间均为 `MajDHTNetwork`；当前版本为 `0.1.0`。

```xml
<PackageReference Include="MajDHTNetwork" Version="0.1.0" />
```

```powershell
dotnet pack MajDHTNetwork.csproj --configuration Release --output artifacts/nuget
```

包内包含 netstandard2.1 的 DLL、XML 文档文件、`README.md`、`PROTOCOL.md`、`IMPLEMENTING.md` 与 `LICENSE`；
测试源码不会被打包。请按所选馈送（feed）的常规发布流程上传 `.nupkg`。

`Publish.ps1` 自动化完整的发布流程：锁定还原、Release 构建、回归与分配测试、NuGet 与符号包、
含运行时依赖与第三方许可证声明的松散 DLL ZIP，以及隔离的 NuGet 消费者与直接 DLL 消费者校验。
它产出：

- `artifacts/nuget/MajDHTNetwork.<version>.nupkg`
- `artifacts/nuget/MajDHTNetwork.<version>.snupkg`
- `artifacts/MajDHTNetwork.<version>.dll.zip`
- `artifacts/dll/<version>/`，未压缩的 DLL 分发包

直接使用 DLL 的消费者除 `MajDHTNetwork.dll` 外，还需要部署 ZIP 中包含的依赖 DLL；目标框架若
自带等效程序集，也可以从框架中解析这些依赖。二进制消费者回归测试在 .NET 11 上验证这种集成方式。

`Publish.ps1` 与 `ValidatePackage.ps1` 按上游仓库结构（`Tools/CSharp/MajDHTNetwork` 与
`Tools/Tests/MajDHTNetwork.Tests`）解析测试工程、运行时许可证与仓库根目录。在搬迁后的副本中
运行时，请使用上面的 `dotnet` 命令，或自行调整这些路径。

## 许可证

MIT，见 [LICENSE](LICENSE)。

## 协议

- [PROTOCOL.md](PROTOCOL.md) — MajDHT v2 线协议（英文）。
- [PROTOCOL.zh-CN.md](PROTOCOL.zh-CN.md) — MajDHT v2 线协议（中文）。
