# 实现一个 MajDHT 节点

[English](IMPLEMENTING.md) | **简体中文**

本指南说明 MajDHT v2 协议的行为方式、协议库公开 API 的构成，以及如何构建自己的节点：
既可以通过构造函数扩展参考实现 `MajDHTNode`，也可以基于公开的协议类型编写一个独立的
参与者。精确的字节布局见 [PROTOCOL.zh-CN.md](PROTOCOL.zh-CN.md)；参考节点的应用层 API
见 [README.zh-CN.md](README.zh-CN.md)。

## 目录

- [公开 API 指什么](#公开-api-指什么)
- [协议模型](#协议模型)
- [协议流程](#协议流程)
- [协议 API 详解](#协议-api-详解)
- [自定义 MajDHTNode](#自定义-majdhtnode)
- [编写独立的节点](#编写独立的节点)
- [兼容性清单](#兼容性清单)

## 公开 API 指什么

程序集暴露两个层次。所有 `public` 成员都受支持、可供应用使用；所有 `internal` 成员都是
实现细节，可能随时变更。

| 层次 | 命名空间 | 用途 |
| --- | --- | --- |
| 应用 API | `MajDHTNetwork` | 运行参考节点：`MajDHTNode`、`DHTNodeOptions`，值类型 `DHTIdentity`、`DHTContact`、`DHTPeer`、`DHTEndpoint`、`DHTTraversalNode`、`DHTManifest`、`DHTDownload`，以及扩展契约 `IDHTContentStore`、`IDHTContentFallback`、`IDHTRoutingTable`、`IDHTRouteSelector` 与它们的默认实现。 |
| 协议 API | `MajDHTNetwork.Protocol`、`MajDHTNetwork.Transport` | 不借助 `MajDHTNode` 直接参与协议：`Wire` 编解码器、`Packet` 信封、每个操作一个编解码类、`MerkleTree`、身份工作量、地址作用域规则、池化帧所有权以及 `SocketTransport`。`DHTContact`、`DHTPeer`、`DHTEndpoint`、`DHTManifest`、`DHTIdentity` 与 `DHTNodeOptions` 中与协议相关的成员（创建与解析签名联系人和清单、编码带观测端点的对等节点、签名、节点摘要、协商公钥、`Snapshot`）也属于这一层。 |

协议 API 就是参考节点运行的那份代码。`MajDHTNode` 没有任何私有编码器：它发送的每个请求、
写出的每个响应都经过这些公开编解码器，因此基于它们构建的节点产生并接受的字节与参考节点
完全一致。

有三类内容刻意保持 internal：

- **机密。** 身份的 X25519 协商标量，以及接受加密提供方密钥对象的原始签名辅助方法。自定义
  节点不需要它们：`Packet.Seal`/`Packet.Open` 与 `DHTIdentity.Sign`/`SignTo` 已覆盖签名与加密。
- **传输层内部。** UDP Cookie 交换、待决交换表与 TCP 会话缓存位于 `SocketTransport` 内部。复用
  该传输层意味着这些行为在所有节点中一致；若自行实现传输层，则必须遵循协议文档的 TCP 与
  UDP 章节。
- **校验缓存。** 让重复出现的联系人可以廉价校验的缓存通过 `DHTContact.Parse` 使用，而不作为类型暴露。

节点*策略*不属于协议 API。身份工作量阈值、重放缓存、路由准入、swarm 配额、按网络限额、超时
以及 Sybil 缓解措施都是节点自己的决定；编解码器只校验消息的结构。自定义节点需要实施自己的
策略，[兼容性清单](#兼容性清单)列出了其中不可省略的部分。

## 协议模型

### 参与者

所有参与者地位相同。每个参与者拥有一个身份，并应答全部操作：它是索引的一部分（`Find`、`Announce`），
提供自己拥有的内容（`Have`、`Block`），并为其他节点牵线（`Traversal`）。联系人中没有任何字段说明拥有者
能做什么或能否访问到。

不愿提供某项操作的节点以状态 1 拒绝；请求方把拒绝视为对端失败并继续尝试其他节点。没有节点中继流量：
在两个方向上都无法直连或打洞的两个对等节点不能通信。下文的“Traversal 节点”指当前为另外两个节点牵线的
任意节点。

### 对象

| 对象 | 类型 | 说明 |
| --- | --- | --- |
| 身份 | `DHTIdentity` | 32 字节 Ed25519 种子。节点 ID 是签名公钥的 SHA-256；X25519 协商密钥由种子派生。身份工作量是节点摘要的 Argon2id 哈希的前导零位数，因此它是密钥本身的属性，每个候选密钥都要花费一次谜题求值。 |
| 联系人 | `DHTContact` | 自签名的通告：签名密钥、协商密钥、严格递增的序号、过期时间，以及最多三个提示（`DHTTraversalNode`），每个提示用节点 ID 与最多两个端点指明一个拥有者与之保持有效会话的 Traversal 节点。联系人从不写明拥有者自己的端点。接收方保留序号最高的那份。 |
| 对等节点 | `DHTPeer` | 联系人配上本节点（或推荐它的节点）观测到它的端点：最多四个地址及各自的 TCP 与 UDP 端口。一个节点的端点以对端从实际数据包中观测到的为准；`DHTEndpoint.Observed` 从套接字源构造一个端点。 |
| 清单 | `DHTManifest` | 描述不可变的内容：长度、块大小与带域分隔的 Merkle 根。不签名，也不过期。 |
| infohash | `string` | 清单编码的 SHA-256，64 个小写十六进制字符。它是内容的唯一名称与路由 ID，可认证清单并进而认证每个数据块。 |
| 数据块 | 字节 + `MerkleTree` 证明 | 文件按 `blockSize` 切块，最后一块可能更短。叶子为 `SHA256(0x00 ‖ block)`，父节点为 `SHA256(0x01 ‖ left ‖ right)`，奇数层复制最后一个节点。只有证明能在所请求的位置与长度上到达清单中的根时，数据块才被接受。 |
| swarm | `FindResponse.Peers` | 最近一小时内宣告过某个 infohash 的节点。 |

### 消息

每个请求与响应都是一个 `Packet`，封装为一个信封：

1. 头部包含版本标签、操作字节（响应置位第 7 位）、接收方节点 ID、全新的临时 X25519 公钥与
   12 字节 nonce。
2. 明文包含发送方的签名联系人、随机 16 字节请求 ID、签发时间（容差 ±120 秒）与操作体。
3. 发送方用 Ed25519 对头部与明文签名；明文与签名用 ChaCha20-Poly1305 加密，密钥由与接收方
   联系人密钥做 X25519 协商后经 HKDF-SHA256 派生，头部作为附加认证数据。

`Packet.Seal` 生成该信封；`Packet.Open` 就地认证并解密，返回已校验的发送方联系人、请求 ID、
类型与请求体。`Hello` 请求是唯一的例外：发送方尚不知道接收方，因此 `Packet.SealHello` 以零
接收方与零密钥发送签名明文，而应答方正常封装其响应。

响应体总是以一个状态字节开头：`0` 后接操作结果，或 `1` 加空结果表示笼统拒绝。`ResponseStatus`
类负责写入与读取这一包装。请求不带该包装。

信封最大 60,000 字节。TCP 上每个信封带 32 位长度前缀，连接双向承载请求与响应。UDP 上每个
请求之前有一次无状态 Cookie 握手，避免伪造源地址触发大响应。`SocketTransport` 实现了两者，
包括重试与响应关联。

## 协议流程

下文描述参考节点在各种情形下的行为。自定义节点只要发送并接受相同的操作即可互通；各流程
实现到什么程度取决于它的用途。

### 加入网络

1. 加入的节点向配置的端点发送 `Hello`（先用首选传输，再用另一种）。应答方在信封中返回其签名
   联系人，响应体为空。
2. 应答方在该端点作出了应答，因此以加入方观测到的端点进入路由表。若启用了 NAT 穿透，加入方向它登记
   （见[穿透协调](#穿透协调)）。
3. 加入方查找自己的节点 ID（`Find` 模式 `Nodes`）以填充邻近联系人，并在路由表为空期间于
   维护中反复重试引导端点。

端点不能标识节点：谁在该端点应答谁就成为第一个联系人，因此引导端点必须来自可信来源。

### 查找

一次查找以节点 ID 或路由 ID（`Nodes`），或 infohash（`Peers`）为目标：

1. 从距目标最近的 `k` 个路由联系人出发，轮转分配到 `DisjointLookupPaths` 条从不查询同一节点的
   路径上。
2. 每条路径对最近的未查询联系人保持 `alpha` 个在途 `Find`，一有应答就发出下一个，并合并更近的引荐。
3. 沉默满一秒的节点不再计入在途：路径会另发一个查询，并同时用另一种传输尝试沉默的节点。迟到的应答
   仍然有效。各传输合计超过 `RequestTimeout` 后，该节点计为失败。
4. 路径在最近的联系人都已应答、失败或沉默，或用完自己那份 `MaxLookupQueries` 时结束。
5. 返回的每个联系人都独立校验；身份工作量不足、已过期或就是本节点的联系人会被丢弃。
6. 合并各路径：作出应答的最近节点，以及 swarm 节点的并集。

查找从不打洞：NAT 之后的节点会出现在路由表中，而上述规则使它们不会拖慢任何操作。

`Find` 的服务端返回距目标最近的路由联系人；模式 `Peers` 还返回 swarm 中最多 16 个随机节点。每个列表另有
26,000 字节预算，使响应保持在信封上限内；每一项都带有应答方自己为该节点观测到的端点。应答方自己提供该
内容时把自己列在最前且不带端点，因为请求方已经知道它在哪里应答。

### 发布

1. 按 `blockSize` 读取流；对每块计算叶子（`MerkleTree.AppendLeaf`），并以叶子哈希为键把块存入
   内容存储。
2. 构建 `MerkleTree`，再用长度、块大小与根创建 `DHTManifest`。下载方需要的就是它的 `InfoHash`，应通过
   对方信任的渠道送达。
3. 查找距 infohash 最近的节点（`Find` 模式 `Nodes`），向它们发送 `Announce`。
4. 每隔 `RepublishInterval` 重复宣告。其他节点一小时后就会忘记它；重复宣告也能送达此后加入到该 infohash
   附近的节点。
5. 把每个文件的清单与叶子和持久化内容存储一起保存的发布者，重启后无需读取文件即可恢复：
   `PublishAsync(manifest, leaves)`。

`Announce` 的服务端把已认证的发送方登记在请求被观测到的源端点上，有效期一小时。infohash 数不超过
`MaxSwarms`，每个 infohash 最多 64 个节点，其中来自同一公网 IPv4 /24 或 IPv6 /32 的最多三个；没有空位时
拒绝。不需要 BitTorrent 的 token，因为 TCP 握手或 UDP Cookie 已经证明了源地址。

### 下载

1. 查找 swarm（`Find` 模式 `Peers`），同时向多个节点发送 `Have`；若随后要下载内容，则使用模式
   `BlocksAndPeers`。第一份与 infohash 相符的清单
   （由 `HaveMessage.ReadResponse` 核对）描述了内容；位图说明哪个节点拥有哪些块。
   若应用知道这类节点的端点，则同时向那里发送 `Hello`，再向应答者发送 `Have`。只要它们没有参与下载就重复这一步：没有
   DHT 时，没有别人能把重启过的节点带回来。
2. 立即向 swarm 宣告自己，并从此时起用已校验的数据块应答对该内容的 `Have` 与 `Block`。
3. 同时向多个节点发送 `Block`（infohash + 索引），总并发不超过 `MaxConcurrentBlockRequests`、每个节点
   不超过 `MaxBlockRequestsPerPeer`。优先选择拥有者最少的块（相同时随机），并从丢包率最低、在途请求与
   失败次数最少的节点获取。
4. 用 `BlockMessage.ReadResponse` 按清单校验每个块（精确长度、位置、证明深度与根），写到它的位置，存入
   本地并保留其证明（`MerkleTree.Add`），以便提供给他人。
5. 所有可获得的块都已请求后，向第二个节点重复请求剩余的块。丢弃较慢的应答；取消请求后，其 TCP 会话仍须等到迟到的应答，
   才能发送下一个请求。
6. 每隔 `HaveRefreshInterval` 向不完整的节点重发 `Have`，每隔 `PeerRefreshInterval` 重新查找。向本节点
   询问同一内容的节点也是候选。
7. 首次询问以及之后每隔 `PeerRefreshInterval`，以模式 `BlocksAndPeers` 询问每个节点，已拥有全部数据块的节点也不
   例外。它介绍的节点只是本次下载中不可信的候选：核对身份工作量，为查找结果留出名额，限制对从未应答者的并发询问，
   并且不再接受失败过的节点。已离开列表只用于忘记这类候选，而且要等所有介绍过它的节点都列出它；绝不因该列表移除应答过
   你的节点。
8. 忽略发送过错误块的节点；移除拒绝过三个块或不可达的节点；`DownloadStallTimeout` 内没有收到新块时失败。

撤下内容、放弃下载或关闭节点时，向最近五分钟内与你交换过 `Have` 的节点各发送一次 `Leave`。不要为它打洞，也不要
久等。内容撤下后仍在进行的下载改用模式 `Blocks` 询问，否则对方又会开始介绍你。服务端只在给出的 infohash 下忘记
发送方自己，并把它移出正在进行的下载。

`StartDownload` 还能导出状态：清单、已写入目标流的块位图、认证这些块的 Merkle 节点，以及最近应答过的节点端点，
恢复下载时会再次联系它们。这是参考节点的本地格式，不属于协议。

`Block` 的服务端在提供之前把存储的字节重新与 Merkle 叶子核对，并写出块与它的证明。存储已丢失的块会从位图
中清除。

### 穿透协调

Traversal 节点协调直连，从不承载登记者之间的流量。每个节点都为他人做这件事。

1. **登记。** 客户端从监听端口在每个它监听的传输上向另一个节点发送 `Traversal` 动作 `Register`。对方记录
   该传输上观测到的源端点，若有排队的引荐则一并返回。客户端在 `NatRegistrationLifetime` 租约内每隔
   `NatPollInterval` 刷新。参考节点向自己的引导节点登记；有效会话少于两个时，再向此前直接应答过它的随机
   路由节点登记，并把有效的会话写入自己联系人的提示。
2. **引荐。** 请求方发送动作 `Introduce` 与目标节点 ID。Traversal 节点要求双方在该传输上都有有效
   登记，生成随机 16 字节、短期有效的票据，把请求方的引荐排入目标队列，并把目标的引荐（联系人、
   观测端点、票据、过期时间）返回给请求方。请求方在请求之前即时登记，因此可以使用目标提示的任意
   节点而不必与它保持会话。提示只含节点 ID 与端点，所以请求方先向该处发送 `Hello`，核对应答节点的 ID 与
   提示一致。
3. **打洞。** 双方从监听端口直接向对方的观测端点发送 `Punch`，请求体就是原始票据，在票据有效期
   内重试。接收方只接受票据有效、对端身份、传输与精确源端点都匹配的探测，随后缓存直连路径。路径
   有效期间，只要它空闲约 `NatKeepAliveInterval`，双方都会经它发送 `Ping`，使 NAT 映射与 TCP 会话保持
   打开；报文已发出的保活连续失败两次后，该路径即被丢弃。
4. **反向连接。** 映射依赖目的端点的目标会从 Traversal 节点未曾见过的端口发出 `Punch`。票据、身份与传输都
   匹配时，接收方允许源端口不同，但地址不能不同。接收方以成功应答，取消未完成的探测，并用同一票据向该来源
   发出自己的 `Punch`，TCP 使用已接受的会话。只有被引荐的身份应答了这次探测后才能缓存路径，绝不能直接缓存
   入站探测的来源。
5. **回退。** 若打洞失败，或经打洞路径的请求失败，请求方改用另一种传输，再尝试下一个 Traversal 节点：先是
   目标提示的，再是自己登记过的。都无法打通可用路径时，下载会移除该节点，直到再次发现它。

### 维护

每隔 `MaintenanceInterval`，参考节点在一天租约结束前重新签名联系人（提示变化时立即重签），清理失效的宣告，
在路由表为空时重试引导端点，查找自己的节点 ID，补充失效的 Traversal 会话，并开始重新宣告上次宣告已满
`RepublishInterval` 的内容。重新宣告与维护循环分开运行，并为进行中的发布让路，直到上次宣告满 45 分钟；这远
早于其他节点忘记它的一小时。

每次维护还会在最多八个距离桶内各随机查找一个标识符。这些桶在 `BucketRefreshInterval` 内没有被查找过，范围从
最远的桶到第 k 个最近的已知节点所在的桶。否则空闲的节点只认识自己附近的节点，查找远处目标时只能从少数旧联系人
开始。这些查找同样与维护循环分开运行。

## 协议 API 详解

### `Wire`：规范编码

无参构造的 `Wire` 是基于池化缓冲区的写入器；基于 `ReadOnlyMemory<byte>` 构造的 `Wire` 是零拷贝
读取器。整数为有符号 64 位大端；字节数组与字符串带长度前缀；字符串为严格 UTF-8。读取器对
每个变长值都接受一个上限，并在截断、超长或负长度时抛出 `InvalidDataException`；`End()` 拒绝
尾随字节，每个完整请求体/结果的编解码器都会调用它。`WrittenMemory` 与 `Bytes(limit)` 返回借用
的视图：写入器的视图在写入器增长或释放前有效，读取器的视图与输入内存同寿。请释放写入器，
它会归还并清零池化存储。

### `Packet`：信封

`new Packet(sender, requestId, kind, body)` 借用其参数，因此在 `Seal` 返回自有的信封字节之前要
保持它们有效。`Packet.Open(identity, envelope)` *就地*解密密文：信封必须独占持有、不能打开两次，
返回的 `Sender`、`RequestId` 与 `Body` 都借用它。认证失败会在抛出 `CryptographicException` 之前把
密文区域清零。

### 操作编解码器

| 类 | 请求 | 成功结果 |
| --- | --- | --- |
| `Ping`、`Hello`（无类） | 空请求体；用 `reader.End()` 读取 | 空；响应信封携带联系人 |
| `FindMessage` | `FindMode` + 目标摘要（`FindRequest`） | 最近节点与 swarm 节点两个 `PeerList`（`FindResponse`）；每个对等节点都带有应答方观测到的端点 |
| `AnnounceMessage` | infohash | 空 |
| `HaveMessage` | `HaveMode` + infohash（`HaveRequest`） | 清单 + `Bitfield` + `SwarmChanges`（`HaveResponse`）：其他 swarm 节点的 `PeerList` 与已离开节点的 ID，模式 `Blocks` 时为 `SwarmChanges.None`；`ReadResponse(reader, infoHash)` 仅在清单与该 infohash 相符时返回 |
| `LeaveMessage` | 1 到 256 个 infohash | 空 |
| `BlockMessage` | infohash + 索引（`BlockRequest`） | 原始块 + 证明（`BlockResponse`）；`ReadResponse(reader, manifest, index)` 校验后才返回 |
| `TraversalMessage` | 先 `ReadAction`，再用 `Register` 或 `Introduce` 的读取器 | 可选的或确定的 `TraversalIntroduction` |
| `PunchMessage` | 原始 16 字节票据 | 空 |

写入器把内容追加到你提供的 `Wire` 中，因此一个请求体或一个结果可以在同一个池化缓冲区内组装，
再用 `ResponseStatus.WriteSuccess` 或 `WriteRejection` 包装。读取器消费定位在请求体起点（对
`TraversalMessage` 则是动作字节之后）的 `Wire`，返回小型结构体，其中的 `ReadOnlyMemory<byte>`
字段借用请求体。任何需要在处理器之外保留的内容（例如后台任务要用的票据）都必须用
`ToArray()` 复制。

### 内容完整性

`MerkleTree.AppendLeaf(writer, block)` 把一个叶子追加到连续的叶子缓冲区并返回用作内容存储键的
叶子哈希；`new MerkleTree(leaves)` 构建树；`Root` 即清单的 Merkle 根；`WriteProof(writer, index)`
把证明写入结果；`MerkleTree.Verify` 按清单、位置与证明校验块；`VerifyLocal` 在提供之前把存储的
块与已构建的树重新核对。

`new MerkleTree(manifest)` 创建只知道根的树。`Add(manifest, index, block, proof)` 校验一个块并保留其证明中的
摘要，此后即使缺少其他块，也能用 `WriteProof` 证明这一块。奇数层的最后一个节点以自身为兄弟时，`Verify` 与
`Add` 会拒绝在该处含有其他摘要的证明，否则这一块将无法再向别人证明。

连续的叶子缓冲区也是 `PublishAsync` 可以代替流接受的输入，因此应用可以持久化它，并在不读取内容的情况下重新
登记内容。`Bitfield` 会统计其中的块数，拒绝长度错误或未使用位被置位的编码；`Overlaps` 判断两份位图是否有
共同的块。

### 身份、联系人与清单

`DHTIdentity.Create(workBits)` 搜索种子直到达到身份工作量；用 `ExportSeed()` 持久化并用
`new DHTIdentity(seed)` 恢复。`DHTContact.Create(identity, hints, lifetime)` 以下一个序号签名联系人；较短的
重载使用一天租约，默认不含提示。`DHTContact.Parse` 校验收到的联系人并复用缓存的校验结果。联系人
从不携带拥有者自己的端点：`DHTPeer.Observed(contact, transport, source)` 把发送方与其请求到来的
套接字源配对，`new DHTPeer(contact, endpoints)` 把它与从别处得知的端点配对，`DHTPeer.Write`/`Read`
把对等节点编码为联系人后接其观测端点，用于推荐。提示是 `DHTTraversalNode`，即节点 ID 加端点；`FromPeer` 从
对等节点得到它。`new DHTManifest(length, blockSize, root)` 描述内容，`Encoded` 或 `ToBytes()` 导出，
`DHTManifest.Parse` 读取。联系人上的 `IdentityWork` 借助进程级缓存求解谜题，并限制每秒最多求值 128 个未知
身份（`IdentityPuzzle`）。

### 传输层

`new SocketTransport(options, handler)` 校验并复制选项，创建未绑定的传输层。`Bind()` 在每个监听
地址上打开选项启用的 TCP 与 UDP 监听器；`TcpPort`/`UdpPort` 报告绑定的端口，用于签名本地联系人；
`Run()` 开始接受请求。`DHTEnvelopeHandler` 收到每个信封及其传输与观测源，并返回封装好的响应；
处理器出错则丢弃该请求。`ExchangeAtAsync(transport, endpoint, envelope, token)` 向固定端点发送一个
信封并以 `OwnedMemory` 返回响应帧，调用方复制所需内容后释放它；它负责请求超时、UDP 重试与
Cookie 握手。`PunchAsync` 是从监听端口发出、带短间隔重试以实现同时打开的同类交换。
`TransmissionCounter` 可选地统计已发送与未应答的传输次数，用于丢包统计。`Stop()` 取消一切，
`DisposeAsync()` 等待排空。

### 辅助类型

`NetworkScope` 对地址分类（回环、链路本地、私有、全球），计算每个按网络配额所用的 IPv4 /24 或
IPv6 /32 网络键，并防御性地复制地址。`XorDistanceComparer` 按到目标的 XOR 距离排序联系人。
`ProtocolTags` 保存规范 ASCII 标签。`OwnedMemory`、`OwnedPacket` 与 `PooledBuffer` 表达谁负责释放
池化帧。`KademliaDHTRoutingTable`、`DefaultDHTRouteSelector` 与 `MemoryDHTContentStore` 是普通的
公开类，自定义节点同样可以复用。

## 自定义 MajDHTNode

如果你需要的只是参考行为配上不同的资源或决策，请通过构造函数扩展 `MajDHTNode`，而不是替换它：

| 扩展点 | 定制内容 | 说明 |
| --- | --- | --- |
| `DHTNodeOptions` | 监听器、引导端点、限额、超时、身份工作量、查找形态、日志 | 构造时校验并复制一次；默认值见 README 的表格。 |
| `DHTIdentity` | 节点 ID | 用 `DHTIdentity.Create` 创建一次，持久化种子，启动时恢复。 |
| `IDHTContentStore` | 数据块存放位置 | 以 Merkle 叶子哈希为键；必须线程安全、响应取消并复制保留的输入。节点会重新校验每次读取。 |
| `IDHTContentFallback` | 只在有节点请求时才取得的内容 | 任何节点都能请求任意 infohash，因此在做任何工作之前必须先廉价地拒绝未知内容。 |
| `IDHTRoutingTable` | 哪些已认证联系人作为跳点保留、保留在哪些观测端点上、哪些作为最近节点返回 | 节点只调用一次 `Initialize`，只把已认证的联系人连同与之交换过数据包的端点传给 `Observe`，把不应答的节点报告给 `ReportFailure`，并丢弃 `Closest` 返回的不可用结果。 |
| `IDHTRouteSelector` | 到某目标的直连尝试顺序，以及依次经哪些 Traversal 节点打洞 | 收到包含传输与丢包统计的 `DHTRouteContext`，以及本节点登记过的 Traversal 节点；可在节点间共享。 |
| `ILogger` | 诊断 | 结构化日志，包含异常类型，但绝不包含消息正文、密钥或用户地址。 |

在这些扩展之下，协议对节点的全部要求（认证、校验、重放保护、配额）仍留在 `MajDHTNode` 内，
这是运行兼容节点最稳妥的方式。只有在需要不同的策略、另一种传输层或另一个
运行时时，才编写独立的节点。

## 编写独立的节点

测试工程中的 `MinimalProtocolNode`（`src/MajDHTNetwork.Tests/src/`）是本节的完整可编译示例：它仅
使用公开类型，提供一个文件、索引他人的通告、从参考节点下载，也能被参考节点发现并下载。

### 1. 身份、选项与传输层

```csharp
var identity = DHTIdentity.Create(options.IdentityWorkBits);   // 持久化 ExportSeed()
var transport = new SocketTransport(options, HandleAsync);
transport.Bind();
var self = DHTContact.Create(identity, Array.Empty<DHTTraversalNode>(), TimeSpan.FromDays(1));
transport.Run();
```

联系人不写明你自己的任何端点：与你通信的节点会观测你的数据包来自哪里，而你从监听端口发送，
使它们观测到的位置可达。把你持有会话的 Traversal 节点写入提示。在 `ExpiresAt` 之前以及提示变化时重新签名
联系人；`DHTContact.Create` 会自动签发严格递增的序号。

### 2. 请求处理器

```csharp
private Task<ReadOnlyMemory<byte>> HandleAsync(ReadOnlyMemory<byte> envelope, DHTTransport transport, IPEndPoint source,
    CancellationToken cancellationToken)
{
    var packet = Packet.Open(_identity, envelope);                      // 认证发送方，就地解密
    if (packet.Kind >= 128 || packet.Sender.NodeId == _identity.NodeId || packet.Sender.IdentityWork < _workBits)
    {
        throw new InvalidDataException("Unexpected response, self request or insufficient identity work.");
    }
    // 建议：在两分钟内合并相同的（发送方, 请求 ID），并拒绝请求体不同的重复 ID。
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
                    Forget(infoHash, packet.Sender.NodeId);       // 从索引、最近接触的节点与下载中移除
                }
                break;
            case Operation.Have:
            {
                var have = HaveMessage.ReadRequest(request);
                var content = LocalContent(have.InfoHash);   // 未知内容抛出 IOException
                // 始终可以不介绍任何节点；可以介绍哪些节点见“需要维护的状态”。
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
                throw new IOException("Unsupported operation.");       // Traversal 与 Punch 用于帮助 NAT 之后的节点
        }
        ResponseStatus.WriteSuccess(body, result.WrittenSpan);
    }
    catch (Exception exception) when (exception is IOException || exception is InvalidDataException)
    {
        ResponseStatus.WriteRejection(body);                             // 绝不泄露原因
    }
    var reply = new Packet(_self, packet.RequestId, (byte)(packet.Kind | 128), body.WrittenMemory);
    return Task.FromResult<ReadOnlyMemory<byte>>(reply.Seal(_identity, packet.Sender));
}
```

处理器必须遵守的规则：

- 信封帧属于传输层，返回的任务完成后即被释放。需要保留的内容必须复制（编解码器返回的联系人
  与清单已是自有对象；原始字节视图不是）。
- 在做任何工作之前，先拒绝响应（第 7 位）、来自自己身份的请求以及身份工作量低于阈值的发送方。
- 回显请求 ID 并置响应位；封装给已认证的联系人 `packet.Sender`，而不是某个地址。
- 拒绝就是状态 1 加空结果。可以为自己的诊断记录失败类型，但不要把细节放到线上。
- `Find` 的应答必须来自路由表与索引，每个对等节点带上你为它观测到的端点；`Announce` 必须把已认证
  的发送方记录在其请求到来的源端点上；`Have` 与 `Block` 只能涵盖你能够提供的块，`Block` 还必须重新
  校验存储的字节。

### 3. 发送请求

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
    Observe(DHTPeer.Observed(response.Sender, transport, endpoint));      // 对端在该端点作出了应答
    return ResponseStatus.ReadResult(response.Body).ToArray();           // 在帧释放前复制
}
```

按从新到旧的观测顺序拨打对等节点的观测端点，每个端点先用首选传输再用另一种，并把 `IOException`、
`InvalidDataException`、`CryptographicException`、`ArgumentException` 与 `SocketException` 视为“尝试下一条
路径”。对端作出应答但拒绝时，`ResponseStatus.ReadResult` 抛出 `RequestRejectedException`（属于
`IOException`），此时换一条路径访问同一节点并无帮助。所有直连路径都失败后，向目标提示的某个 Traversal 节点
登记，请求它引荐目标并打洞，再经打通的路径重发已封装好的信封。要让自己能以这种方式被访问，需在一两个节点上
保持刷新的登记，把它们写入自己的提示，并响应轮询到的引荐。`Hello` 用 `SealHello` 发送，事先不知道发送方，
因此只校验类型与请求 ID，然后把发送方当作在该端点观测到的联系人；若端点来自提示，还要核对节点 ID。

### 4. 需要维护的状态

| 状态 | 原因 | 可复用的类型 |
| --- | --- | --- |
| 路由表 | 应答 `Find` 与作为查找种子；只在你自己观测到的端点上准入联系人：应答了你的那个端点，或其请求的源端点（前提是它随后应答了发往该处的 Ping）；每个桶中每个全球网络最多两个联系人，整表最多十个；桶满时保留一些已验证的联系人，用来替换失效的联系人 | `KademliaDHTRoutingTable`、`XorDistanceComparer`、`NetworkScope` |
| swarm 索引 | 应答 `Find` 模式 `Peers`；宣告一小时后失效；每个 infohash 最多 64 个节点、每个公网网络最多三个；限制 infohash 数量 | `NetworkScope.NetworkKey`、`IsDiversityLimited`、`Crypto.Shuffle` |
| 最近接触的 swarm 节点（可选） | 应答 `Have` 模式 `BlocksAndPeers` 时介绍节点：只限五分钟内以该模式询问过你、或应答过你的 `Have` 的节点，使用你观测到的端点，略去请求方与即将到期的联系人；数量限制与 swarm 索引相同，但分开保存。其中发来 `Leave` 或在你的下载中失败的节点，记为已离开并保留五分钟，直到它再次与你交换 `Have` | `SwarmChanges`、`PeerList`、`DHTPeer.Observed` |
| 本地内容 | 应答 `Have` 与 `Block`；提供前校验 | `DHTManifest`、`Bitfield`、`MerkleTree`、`IDHTContentStore`、`MemoryDHTContentStore` |
| 重放缓存 | 合并重传，两分钟内拒绝内容不同的重复请求 ID | 用 `Crypto.Hash` 计算 `packet.Body` 的摘要 |
| 穿透状态（可选） | 每个传输的登记及其观测端点、引荐队列、票据 | `TraversalMessage`、`TraversalIntroduction` |

### 5. 与参考节点互测

启动一个 `MajDHTNode`，把 `BootstrapEndpoints` 指向你的节点，检查 `BootstrapAsync` 返回 1、
`KnownPeers` 包含你的节点、`FindPeersAsync` 与 `GetManifestAsync` 能看到你的内容、`DownloadAsync`
成功；然后反过来用你的客户端代码测试。测试工程中的 `CustomNodeTests` 正是对 `MinimalProtocolNode`
做这件事。两边的 `IdentityWorkBits` 必须一致；测试工程把默认值设为 0，生产网络使用 12。

## 兼容性清单

满足以下条件的节点与 MajDHT v2 参考节点兼容：

- 只通过 `Packet` 信封与规范编解码器通信，信封不超过 60,000 字节，容忍 ±120 秒时钟偏差；
- 应答 `Ping`、`Hello`、`Find` 与 `Announce`，对未实现的操作以状态 1 拒绝，绝不以不同的请求 ID 或
  操作回应请求；
- 要求发送方、应答方与引荐都达到网络的身份工作量，拒绝自己的身份以及以请求形式到达的响应；
- 校验它接受的每个联系人、清单与数据块，只接受 infohash 来自可信渠道的内容；
- 只把 `Announce` 的已认证发送方以观测到的源端点登记为 swarm 节点，一小时后忘记它，并为索引设置配额；从 `Have`
  听说来的节点绝不进入该索引或路由表；
- 以短于一小时的间隔重复自己的宣告；
- 收到 `Leave` 时，在给出的 infohash 下忘记已认证的发送方；拒绝该操作的节点仍然兼容，只是会继续介绍已离开的节点；
- 只声明自己能够提供的块；Merkle 某层末尾没有配对的节点，在证明中以该节点本身作为兄弟；
- 绝不宣告自己的端点，只在自己观测到的端点上把联系人纳入路由，以自己观测到的端点推荐对等节点，
  并限制每个全球网络的联系人数；
- 在过期前以递增序号重新签名联系人，只提示自己持有有效会话的 Traversal 节点；
- 若为他人牵线，限制登记、引荐队列与票据的数量。
