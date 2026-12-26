# 设计 03：Rust 数据面、透明拦截与长期运行稳定性

> 状态：Draft for review。相关：[总体架构](00-overview.md)、[身份与凭证](01-identity-and-credentials.md)、[L7 策略](02-policy-model.md)、[Go 控制面与 Cilium](04-control-plane-and-cilium.md)。

> 场景：面向 **Agent 沙箱与运行时** 的高周转短生命周期 Pod；数据面按 7×24 长期驻留、单进程承载多租户沙箱流量来设计，所有路径以“有界、可预测、fail-closed”为第一约束。

## 1. 技术选型

| 关注点 | 选型 | 理由 |
| --- | --- | --- |
| 运行时 | `tokio`（multi-thread runtime） | 成熟、可观测、生态完整；按 worker 线程扩展 |
| HTTP | `hyper`（HTTP/1.1 + HTTP/2 服务端与客户端，配合 `hyper-util`） | 严格解析、流式 body、HTTP/2 多路复用、成熟背压；不自行解析 HTTP |
| TLS | `rustls` + `tokio-rustls`（crypto provider 二选一：`aws-lc-rs` 默认，`ring` 可选） | 纯 Rust 内存安全、无 OpenSSL 动态库；TLS 1.2/1.3、ALPN；支持动态证书解析器（`ResolvesServerCert`） |
| 动态证书 | `rcgen`（用本地中间 CA 私钥签发叶证书） | 支持 ECDSA P-256 快速签发；与 rustls 的 `CertifiedKey`/签名 key 集成；叶证书与中间证书链可控 |
| gRPC / 快照 | `tonic` + `prost`（含 mTLS）+ `zstd` | 与 Go 控制面共享 protobuf；双向流做块级增量推送（`SnapshotBlock` + `SnapshotManifest`）、ACK/NACK、心跳与租约；zstd 解压有界且在阻塞池执行 |
| 序列化 | `serde` / `serde_json`（≤ 必要处），protobuf 承载主要快照数据 | 快照体积小、解析可预测 |
| 缓存 | 自研有界 LRU+TTL 或成熟有界缓存（如 `moka` 仅用于同步/有界场景） | 必须能精确设上限、TTL、逐出回调、指标；禁止无界 map |
| 敏感数据 | `secrecy` + `zeroize` | 凭证值不实现 `Debug`/`Display`，drop 时清零；不落盘 |
| 日志/追踪 | `tracing` + `tracing-subscriber`；OTLP/Prometheus 导出 | 结构化、字段脱敏、限速 |
| 性能剖析（可选 feature） | `pprof-rs`/`pprof`（SIGPROF CPU 采样，pprof protobuf 输出）、`tikv-jemallocator` + `tikv-jemalloc-ctl`（jemalloc 堆剖析/分配统计）、`tokio-metrics`（runtime 调度/队列指标）、`tokio-console`（仅 staging/开发构建，`tokio_unstable`） | 预留 CPU/内存/异步调度瓶颈分析；pprof 格式兼容 `go tool pprof`/Pyroscope/Grafana Alloy；默认关闭、独立 admin 端口、限时限并发，不在请求热路径 |
| Unsafe | 代理/策略/凭证 crate 禁止 `unsafe`（`#![forbid(unsafe_code)]`）；redirector/init 仅最小 syscall 封装 | 减少内存安全风险；自定义二进制解析器全部 safe Rust + fuzz |

不使用的技术：**WASM / Proxy-Wasm 插件、Lua、JavaScript、CEL/Rego、动态库加载、解释型策略、OpenSSL/CGO**。

## 2. Workspace 与进程结构

```text
crates/
  aegress-common/       PROXY v2 编解码（含 TLV 0xE0 身份 JWT、0xE1 协议版本）、ClientHello SNI 解析、快照块/Manifest 编解码与 digest、指标/审计类型
  aegress-policy/       PDP：快照索引、规则匹配、TLS 预检、L7/MCP 评估；无任何 secret 类型
  aegress-credential/   CDP：Provider trait 与内置实现、token cache、singleflight、注入器、可选 sender-constraint 模块（DPoP RFC 9449 / mTLS RFC 8705）
  aegress-proxy/        gateway 可执行文件：TLS 监听、redirector 对端、HTTP 代理、admin/metrics、gRPC 快照 watch 客户端与块缓存
  aegress-redirector/   sidecar 可执行文件（Linux）：127.0.0.1:15001、SO_ORIGINAL_DST、SO_MARK、TLS 客户端
  aegress-init/         init helper（Linux）：CA bundle 合并、iptables/ip6tables、等待 redirector
```

> 数据面不链接 Kubernetes client（无 informer/watch API Server 的代码），只通过 `tonic` 的 mTLS 双向流从控制面接收版本化快照（`WatchSnapshots`）；这减少数据面依赖面与凭据暴露面。

依赖方向严格单向：

```text
aegress-proxy ──> aegress-policy     (Decision + CredentialRequirement；无凭证值)
      │
      └────────> aegress-credential (接收 CredentialRequirement 与 identity，返回 HeaderMutation / 上游 TLS profile)
aegress-redirector / aegress-init ──> aegress-common
```

- `aegress-policy` 的公开 API 不含任何凭证值或 provider 配置；它只输出 `Vec<CredentialRequirement>`（provider 标识、身份、目标绑定），由 `aegress-proxy` 交给 `aegress-credential`。
- `aegress-credential` 的 `ResolvedInjection` 只在最终写入上游请求头时短暂存在，用 `secrecy::SecretString` 包装，不参与日志/审计/指标。
- gateway 进程以非 root（UID 15001，distroless/static 镜像，只读根文件系统，drop ALL capabilities，`allowPrivilegeEscalation: false`）运行；监听 15080/15090 非特权端口。

## 3. Gateway 监听与连接生命周期

### 3.1 隧道监听 `:15080`

**传输**：TLS 1.2/1.3，**服务端认证**（gateway 服务证书由 Control CA 签发，SAN 含 `aegress-gateway.<ns>.svc` 等）。Sidecar 校验服务证书（`ServerName = aegress-gateway.<ns>.svc`，`RootCAs = Control CA`），拨号地址与校验名解耦（node 模式拨 `hostIP`，service 模式拨 ClusterIP/DNS）。

> v1 不在 sidecar↔gateway 之间做 client-cert mTLS；客户端身份由通道内的工作负载 JWT 证明（见下）。TLS 防止 token 与载荷在集群内明文传输，JWT 的签名、受众、过期由 gateway 校验。对需要通道级双向认证的环境，后续可增加可选的 sidecar 客户端证书模式（由同一 Control CA 签发），不改变上层协议。

**连接开头帧**（TLS 握手完成后、业务字节之前）：

1. **PROXY protocol v2 头**（HAProxy 规范二进制格式）：
   - signature `\r\n\r\n\0\r\nQUIT\n`，version 2，command `PROXY`（0x21），family `TCP4`（0x11）或 `TCP6`（0x21）；
   - 源地址/端口 = 原始连接在 Pod 内的源地址（Pod IP:ephemeral）；目的地址/端口 = **`SO_ORIGINAL_DST` 得到的原始目的 IP:port**；
   - 携带 TLV：类型 **`0xE0`**（PROXY v2 规范保留的本地/实验范围）内容为 compact JWT 身份 token 的 UTF-8 字节（≤ 8 KiB）；可附带 `0xE1` 客户端协议版本字符串（长度 ≤ 32）。
2. 随后直接是客户端与原始目的之间的字节流（通常是 TLS ClientHello，也可能是明文 HTTP 或其它 TCP 协议）。

**读取限制**：整个 PROXY v2 头（含 TLV）总长 ≤ 16 KiB，超限/签名错误/地址族不支持/缺少身份 TLV → 立即关闭并计数。PROXY v2 头不合法，或 `dst` 是 loopback/link-local/metadata 等受保护地址 → 拒绝。

**工作负载身份**：gateway 用当前快照内的 `IdentityProvider` JWKS 本地验签 TLV 中的 JWT，得到 `WorkloadIdentity`。验签失败、过期、`aud`/`iss` 不匹配 → 关闭连接，审计 `identity_invalid`。**不使用任何未验证的请求头来推断身份。**

**每连接上下文**：

```rust
struct ConnCtx {
    conn_id: u64,
    identity: Arc<VerifiedIdentity>,   // namespace / service_account / subject / issuer / exp / 审计属性
    orig_src: SocketAddr,
    orig_dst: SocketAddr,              // 原始目的 IP:port（来自 PROXY v2）
    snapshot_version: u64,             // 连接建立时的快照版本（用于审计；评估时用当前快照）
}
```

### 3.2 协议探测（有界 peek）

读取最多 64 KiB 缓冲（不消费；使用可重放的 peek 缓冲 `BufReader`/自定义 `BufferedConn`），带 1–2 秒首字节超时：

1. **TLS ClientHello**（record type `0x16`，后续版本字节 `0x03 0x01..0x04`）：
   - 解析一个完整 ClientHello（支持跨多个 TLS record 的握手消息；总计 ≤ 64 KiB；不支持 SSLv2/畸形）得到 SNI、ALPN、签名算法等；
   - 解析失败 → 关闭/拒绝（不做“猜测性透传”）。
2. **明文 HTTP**（以已知 method + 空格开头，或符合 HTTP/1.x 请求行）→ 进入 HTTP 服务路径（无 TLS，scheme=http）。
3. 其它字节 → 原始 TCP 路径（hostless L4 规则评估，见设计 02 §3.8）；最多 peek 首 16 字节做识别，不读取全部。

### 3.3 TLS 路径

1. **TLS 预检（PDP）**：`aegress-policy::preflight_tls(identity, orig_dst, sni)` → `Reject | Inspect | Passthrough`（算法见设计 02 §3.7）。
2. **Passthrough**：先执行目标绑定校验（设计 02 §3.10）：`destCIDRs` 命中，或 `destinationBinding: resolveHost` 且有界 DNS 解析结果包含 `orig_dst.ip`（解析缓存 TTL 30s、最多 8 个结果、失败 fail-closed）；通过后打开到 `orig_dst` 的 TCP 连接（使用已 peek 的缓冲数据 + 后续原始字节），`copy_bidirectional` 透传；无凭证、无解密。审计记录 SNI、规则、字节数（可选）；校验失败 → `destination_unverified` 拒绝。
3. **Reject**：可选发送 TLS alert（`handshake_failure`/`access_denied`），关闭连接；计入 `denied_tls`。
4. **Inspect / MITM**：
   - 用 `tokio_rustls::LazyConfigAcceptor`（或自定义 `Acceptor`）读取 ClientHello，取 SNI（空则用 `orig_dst.ip()` 字符串）并构造仅提供 `http/1.1` 与 `h2` 的 `ServerConfig`：
     - `cert_resolver` 使用当前快照对应 gateway 的中间 CA（`Arc<MitmIssuer>`）+ 有界叶证书缓存；
     - `alpn_protocols = [b"h2", b"http/1.1"]`；
     - TLS 1.2 最小版本（建议 1.3 优先）；禁用不安全套件/压缩/重协商；会话恢复用 rustls 服务端 `ServerSessionMemoryCache`（有界，例如 4096 条）；
     - 完成握手后进入 HTTP 服务。
   - **叶证书签发**（`rcgen`）：
     - Key：每个 host 生成独立 ECDSA P-256 密钥（避免共享叶密钥）；若性能测试显示 keygen 成本高，可改为每个 gateway 一个复用叶密钥 + 每 host 独立证书（风险是跨 host 密钥复用；默认独立 key）。
     - 证书：`CN = host`，SAN 为 DNS 名（或 IP SAN 当 host 是 IP 字面量），`NotBefore = now - 5m`，`NotAfter = now + min(24h, issuer.NotAfter - 1h, leafTtl)`，随机 128-bit serial，EKU ServerAuth，KeyUsage DigitalSignature；由 gateway 专属 MITM 中间 CA 签发；链 = `[leaf, intermediate]`（root 由客户端本地信任）。
     - 签名/密钥生成在 `tokio::task::spawn_blocking` 的有界阻塞池中执行（限制并发，防止突发握手打满 CPU）；缓存未命中时同一 host 用 singleflight 合并。
     - 缓存：`moka`/自研分片 LRU，容量默认 4096（可配 256–65536），条目 TTL ≤ 1h 且在中间 CA 轮换/快照更新时清空；缓存满时逐出最旧条目，不无限增长；指标 `tls_leaf_cache_{hits,misses,entries}`。
5. **HTTP 服务**：
   - 使用 hyper 的 HTTP/1.1 与 HTTP/2 服务端连接；HTTP/1.1 保持 keep-alive；HTTP/2 并发流有上限（如 256/连接，可配）。
   - 对 HTTP/1.1 `Upgrade`（WebSocket 等）：MITM 模式直接返回 `501 upgrade_not_supported_in_inspect_mode`，提示使用 passthrough 规则；不实现半吊子 Upgrade 转发。
   - 每个请求进入统一 pipeline（§4）。

### 3.4 明文 HTTP 路径

跳过 TLS 预检；按 HTTP 请求的 `Host` 与 `orig_dst` 做完整 L7 评估；响应与 TLS 路径一致。scheme 视为 `http`；host-based allow 需通过目标绑定校验（设计 02 §3.10：`destCIDRs` 命中或 `resolveHost` 解析结果包含 `orig_dst.ip`），否则拒绝 `destination_unverified`；凭证规则仅在其 `scheme: http` 且 `allowInsecure: true` 时可能命中（警告并审计）。

### 3.5 原始 TCP 路径

对非 TLS、非 HTTP 的原始字节流，按设计 02 §3.8 只评估 hostless 且无 L7 条件的规则；允许（allow 或 passthrough）则透传到 `orig_dst`，不注入凭证；拒绝则关闭。

## 4. HTTP 请求处理 Pipeline

每个请求（HTTP/1.1 或 HTTP/2 流）执行：

```text
1. 读取请求头（hyper 已做大小/数量限制：默认 max header 32 KiB，可配；请求方法/URI 校验）
2. 解析请求属性：
   - host = canonicalize(Host / :authority)                （失败 → 400）
   - path = canonicalize_path(URI path)                    （失败 → 400）
   - method = 大写 method
   - 若任何选中策略（enforce/audit）存在可能适用于该 host/port 的 mcp 规则，
     且请求可能为 JSON-RPC（POST + JSON Content-Type）：
       读取 body 至上限（默认 1 MiB，硬上限 4 MiB）并解析（见设计 02 §3.6）
       batch → 403 mcp_batch_unsupported
       非 JSON/超限 → mcp 规则不命中，body 按下列方式处理
3. PDP: aegress-policy::evaluate_http(snapshot, identity, req)
     → Decision { effect: Allow | Deny, rule, credential_requirements, audit_events }
   - Deny: 返回 403 JSON（含 error、reason、rule；不含内部 IP/凭证信息），记录审计/指标；结束
   - Allow: 继续
4. CDP（仅当有 credential_requirements 且请求为 enforce allow）:
     aegress-credential::resolve(requirements, identity, ctx)
     → 成功：Vec<HeaderMutation> + 可选 UpstreamTlsProfile（mtls 发送方约束）
     → 失败：返回 503/502（不转发上游），审计 provider 名与错误类别
     - 若 provider 启用 senderConstraint: dpop：本次解析/本次请求生成 DPoP proof（每请求新 `jti`，含 `htm`/`htu`/`ath`），HeaderMutation 写入
       `Authorization: DPoP <token>` 与 `DPoP: <proof>`（按 §设计 01 §2.8）；
     - 若 senderConstraint: mtls：选择客户端证书 TLS profile，由上游连接池按 profile 隔离。
5. 构造上游请求：
   - 克隆请求；剥离 hop-by-hop 与代理内部头（含客户端自带的 `DPoP` / `Authorization` 等，再由 CDP 写回）；
   - 应用 HeaderMutation（overwrite：先删同名 header 的所有变体；placeholder：仅替换精确占位值）；
   - Scheme：TLS 路径为 https，明文路径为 http；
   - 目标：固定为 orig_dst.ip():orig_dst.port（绝不使用 Host 重新解析 DNS）；
   - Host 头保留规范化后的 host（含原始非默认端口）；HTTP/2 转 HTTP/1.1 或反向时按 hyper 规则转换；
   - 请求体：若已为 MCP 缓冲则用 Bytes 重放；否则流式转发（不整包缓冲）。
6. 选择/建立上游连接（§5），发送请求，流式回传响应：
   - 复制响应状态与 end-to-end 头（剥离 hop-by-hop）；每读到一块 body 即写回客户端并在需要时 flush（SSE/分块流式无整包延迟）；
   - 记录状态码、字节数、TTFB、总耗时；
   - 上游返回 401/403 且本次注入了 oauth token 且请求可安全重放 → 刷新凭证并重试一次（§见设计 01 §2.4）。
7. 审计事件 + 指标（§7）。
```

**请求体缓冲边界**：除 MCP 检查外，请求体/响应体始终流式；MCP 缓冲上限既是安全边界也是内存边界（每 worker 并发 MCP 大请求数受信号量限制，避免 `并发 × 1MiB` 失控）。

### 4.1 LLM / SSE 快速透传路径

LLM 请求是主要放行流量，设计上作为白名单目标走最短、无 body 处理路径：

- 请求进入后只解析 HTTP 头（Host/authority、method、path）并做 PDP 评估；策略无 `mcp` 条件时不读取请求体（hyper 以流式 `Body` 透传给上游）。
- 命中 allow 后：可选 CDP 注入请求头（含可选发送方约束 proof/客户端证书选择）→ 上游连接池复用 → 请求体流式发送；上游响应（包括 `text/event-stream` SSE）每读取一块立即写回客户端并 flush，不等待完整响应、不缓存、不改写。
- 感知不到 LLM payload：不做 JSON 解析、Token 计数、模型路由、内容过滤；审计只记元数据；内存占用与 body 长度无关（仅受固定连接缓冲与 HTTP/2 流控窗口约束）。
- HTTP/1.1 keep-alive 与 HTTP/2 多路复用均可用于 LLM 长连接；SSE 响应空闲超时按配置（默认不短于上游/客户端空闲策略），连接断开时双向取消上游请求（取消传播）。
- 性能目标（待基准验证）：对已缓存叶证书的 LLM API，代理自身新增 p99 延迟 ≤ 2ms（不含 TLS 首次握手与上游时间）；SSE 分块转发的附加缓冲延迟 ≤ 1 个事件循环调度周期。

## 5. 上游连接与连接池

- 上游地址固定为 `orig_dst`（原始 IP:port）；**不**用 Host/SNI 重新做 DNS 解析，避免 DNS 重绑定改变目标。
- 连接池 key：`(scheme, orig_dst.ip, orig_dst.port, canonical_host, sni_for_upstream, upstream_tls_profile, sender_constraint_profile)`；不同目标、不同客户端证书/DPoP 约束模式绝不共享连接。
- 每个池条目一个 hyper 客户端连接池：HTTP/1.1 keep-alive 或 HTTP/2 多路复用（ALPN 由上游决定，`ForceAttemptHTTP2=true` 等价行为）；上限 `max_idle_per_host`、`max_concurrent_streams`、`idle_timeout`；池条目总数有上限（LRU 关闭空闲连接），防止 `identity × host × dst` 导致 fd 耗尽。
- 上游 TLS：`rustls` 客户端；信任根 = 系统根（webpki-roots 或系统证书，按镜像配置）+ 可选自定义 CA bundle（gateway 启动参数/Helm 值）；`ServerName = canonical_host`（TLS 路径在 MITM 后 Host 即证书校验名；明文路径无 TLS）；默认严格校验，**没有 insecureSkipVerify**。启用 `senderConstraint.mode: mtls` 的 provider 使用带客户端证书的 `ClientConfig`（按证书 SHA-256 指纹缓存配置，不可变）。
- 上游连接建立有连接超时（默认 5s）、TLS 握手超时（5s）、响应头超时（可配，默认 60s，SSE 场景响应头到达后 body 无总超时但有空闲超时/心跳）；请求总时限按需配置（默认无硬上限，支持 `maxRequestDuration` 可配）。
- 上游 TLS 错误 → `502 upstream_tls_error`；连接超时 → `504`；不重试非幂等请求（`GET/HEAD/OPTIONS` 可在连接复用失败时由 hyper 自动重试，业务层不额外重试）。

## 6. Redirector Sidecar（`aegress-redirector`）

**运行位置**：Pod 的 `initContainers` 首位，`restartPolicy: Always`（Kubernetes native sidecar，K8s ≥ 1.29）。普通容器安全上下文：非 root（UID 15001），`readOnlyRootFilesystem: true`，drop ALL，仅 add `NET_ADMIN`（用于 `SO_MARK`；若实测 `SO_MARK` 不需要可去掉，见设计 04 安全说明），`allowPrivilegeEscalation: false`。

**配置（环境变量）**：

| 变量 | 示例 | 说明 |
| --- | --- | --- |
| `AEGRESS_LISTEN` | `127.0.0.1:15001` | 仅监听 loopback |
| `AEGRESS_GATEWAY_ADDR` | `$(AEGRESS_NODE_IP):15080` 或 `aegress-gateway.aegress-system.svc:15080` | 实际拨号地址 |
| `AEGRESS_GATEWAY_SERVER_NAME` | `aegress-gateway.aegress-system.svc` | TLS 校验名（与拨号地址解耦） |
| `AEGRESS_TLS_CA_FILE` | `/etc/aegress/control/ca.crt` | Control CA 公钥（只读挂载 ConfigMap/Secret，仅 sidecar 可见） |
| `AEGRESS_IDENTITY_TOKEN_FILE` | `/var/run/secrets/aegress/token` | projected bound SA token（只读，仅 sidecar 挂载） |
| `AEGRESS_MARK` | `1` | `SO_MARK` 值（与 init 规则一致） |
| `AEGRESS_DIAL_TIMEOUT` | `5s` | 连接 gateway 超时 |
| `AEGRESS_MAX_CONNS` | `4096` | 并发连接上限（信号量，超出时关闭新连接/短暂等待） |

**处理流程**：

1. accept（semaphore 限制并发，超出直接 shutdown 新连接且计数）。
2. `getsockopt(fd, SOL_IP, SO_ORIGINAL_DST)` 取原始目的（IPv4；IPv6 在 init 阶段已被阻断；不支持时关闭并计数）。解析 `sockaddr_in` 时注意端口字节序。
3. 读取身份 token：带内存缓存（记录文件 mtime/inode 与读取时间，文件变化或每 30s 重读一次；projected token 由 kubelet 轮换）；读取失败 → 关闭连接（fail-closed，日志限速）。
4. 建立 gateway 连接：`TcpStream::connect` 前对 socket 设置 `SO_MARK=mark`（`setsockopt`，Linux）；拨号地址支持 IP:port 或 DNS（service 模式通过集群 DNS 解析）；超时 `dial_timeout`。
5. `tokio-rustls` 客户端：`RootCAs = control CA`，`ServerName = AEGRESS_GATEWAY_SERVER_NAME`，ALPN 不需要（内部隧道为原始字节流，不协商 HTTP）；TLS 1.2/1.3。
6. 写 PROXY v2 头（src=本地地址:端口，dst=原始目的 IP:port；TLV 0xE0 = token 字节）；随后 `copy_bidirectional`（正确处理半关闭：TCP `shutdown(Write)` 与 TLS `close_notify`）。
7. 任何错误：关闭两侧；不尝试直连原始目的（无 fail-open 路径）。

**性能**：每个连接一次 `getsockopt` + 一次（通常复用的）TLS 到 gateway + 一次 PROXY 头写入；无额外缓冲拷贝（tokio `copy_bidirectional` 使用栈上 8–16 KiB 缓冲）；token 缓存避免每连接读盘。

## 7. Init Helper（`aegress-init`）

`aegress-init setup` 作为普通 init container（非 native sidecar）运行，root + `NET_ADMIN`（`readOnlyRootFilesystem: true`，drop ALL 后仅 add `NET_ADMIN`），读取：

- `AEGRESS_INIT_CONFIG_B64`：base64(JSON) `{mode, includeCIDRs, excludeCIDRs, ports, redirectPort, mark, waitForRedirector}`（webhook 计算，包含全局 `clusterCIDRs`）；
- `AEGRESS_WORKLOAD_CA_PEM_B64`：workload root CA 公钥；
- `AEGRESS_CA_OUT_DIR=/var/run/aegress/ca`（共享 emptyDir 的挂载点）。

步骤（任一步失败 → 非零退出 → Pod 不启动）：

1. **CA bundle**：创建目录（0755）；写 `workload-ca.crt`（0644）；合并系统 CA（`/etc/ssl/certs/ca-certificates.crt`，镜像内提供）与 workload root CA 写 `ca-certificates.crt`（0644）。系统 bundle 不存在时只写 workload CA（并 warning）。
2. **IPv4 iptables（nat 表）**：以幂等方式（清理旧链后重建）：
   ```text
   iptables -w 5 -t nat -N AEGRESS_OUTPUT           (已存在则忽略)
   iptables -w 5 -t nat -F AEGRESS_OUTPUT
   iptables -w 5 -t nat -C OUTPUT -p tcp -j AEGRESS_OUTPUT 2>/dev/null || \
   iptables -w 5 -t nat -A OUTPUT -p tcp -j AEGRESS_OUTPUT
   AEGRESS_OUTPUT 链内按顺序：
     -o lo -j RETURN
     -m mark --mark <mark>/<mark> -j RETURN
     -d 127.0.0.0/8 -j RETURN
     (对每个 excludeCIDR) -d <cidr> -j RETURN
     mode=external: -p tcp -m multiport --dports <p1,p2,...> -j REDIRECT --to-ports 15001
     mode=cidrs:    (对每个 includeCIDR) -d <cidr> -p tcp -m multiport --dports <...> -j REDIRECT --to-ports 15001
   ```
   - multiport 每 15 个端口一组分块（iptables 限制）；空端口列表/空 includeCIDRs 在 webhook/init 校验阶段报错。
   - REDIRECT 将本地生成的包映射到 `127.0.0.1:<redirectPort>`（Linux 语义）。
3. **IPv4 QUIC 兜底**（filter 表，幂等 `-C || -I`）：
   ```text
   iptables -w 5 -I OUTPUT 1 -p udp -m multiport --dports 443,80 -m mark ! --mark <mark>/<mark> -j REJECT
   ```
   阻止 HTTP/3/QUIC 绕过（浏览器/客户端会回落到 TCP/TLS）；sidecar 的标记流量不受影响。
4. **IPv6 fail-closed**：若 `/proc/net/if_inet6` 存在（内核启用 IPv6），用 `ip6tables` 安装：
   ```text
   ip6tables -w 5 -I OUTPUT 1 ! -o lo -m mark ! --mark <mark>/<mark> -j REJECT
   ```
   仅放行带 mark 的 sidecar 流量（sidecar 走 IPv4 gateway 时也已标记，规则仍安全）。`ip6tables` 缺失/执行失败 → 报错退出（fail-closed；v1 不做 IPv6 拦截重定向，只阻断防绕过）。后续可支持 IPv6 透明代理作为增强。
5. **等待 redirector 就绪**（native sidecar 模式）：轮询 TCP connect `127.0.0.1:15001`（例如 100ms 间隔，最长 30s，可配）；失败 → 退出非零。确保后续用户 init container 与应用容器启动时 redirector 已可接收连接。
6. 不修改应用容器的 `/etc` 系统文件；只通过 shared emptyDir + 应用容器环境变量提供 CA（见设计 04）。

> 关于用户自定义主容器已有 `SSL_CERT_FILE` 等环境变量：webhook 会用合并后的 Aegress bundle 覆盖这些变量（保留其他环境变量），文档提示如果用户需要额外自定义 CA，应通过 `aegress-workload-ca` 配置或 image 内置 CA。

## 8. 稳定性设计：有界一切（Bounded Everything）

长期运行（7×24，流量突增、控制面抖动、IdP 故障、扫描/攻击流量）是首要工程约束。所有可能增长的资源都必须有明确上限、逐出策略与指标：

| 资源 | 默认上限（可配） | 溢出/超限行为 |
| --- | --- | --- |
| 监听器 TCP 连接数 | 100,000（按内存与 fd 上限调） | 停止 accept/立即关闭新连接，`connections_rejected_total`++ |
| 每连接并发 HTTP/2 流 | 256 | hyper 流控拒绝新流（REFUSED_STREAM），不排队 |
| 每 worker 并发 MITM 握手/证书签发 | 128（阻塞池并发限制） | 连接在 accept 队列等待至超时，超时关闭；有界队列 |
| 请求头大小 / 数量 | 32 KiB / 100 头 | hyper 返回 431/400 |
| 请求行/URI 长度 | 8 KiB | 414/400 |
| MCP 检查缓冲 body | 1 MiB（硬上限 4 MiB）；每 worker 并发缓冲总额信号量（如 64 MiB） | 超过单请求上限 → mcp 规则不命中/按策略；超过缓冲信号量 → 503（不排队阻塞） |
| 响应流式缓冲 | tokio copy 固定 16 KiB/方向 + hyper 流控窗口 | 背压自动作用到上游读取，无无界队列 |
| 叶证书缓存 | 4096 条（256–65536），TTL ≤ 1h | LRU 逐出；singleflight 合并同 host 签发 |
| 目标绑定 DNS 校验缓存 | 4096 个 host，每 host 最多 8 个 A/AAAA，TTL 30s | 过期/快照更新清空；解析失败 fail-closed |
| 会话恢复缓存 | 4096 条 | rustls 自身 LRU/逐出 |
| Token 缓存（CDP） | 全局 50,000 条 / 每 provider 10,000；TTL 上限 1h | LRU + TTL 逐出；超限时拒绝新条目并 fail-closed（503），不无限分配 |
| IdP 负缓存 | 每 (provider, identity) 5s | TTL 过期；条目计入 token cache 上限 |
| DPoP nonce 缓存（可选发送方约束） | 每 provider/origin 64 条 | 仅保存最新 nonce；不缓存 proof（每请求新生成）；LRU/TTL 逐出 |
| 发送方约束密钥/证书 | 每 provider 1 组活跃密钥/证书（来自快照） | 快照更新原子替换；旧条目缓存失效；不落盘、不进日志 |
| 上游连接池 | 全局 16,384 空闲连接/条目；每池 64 idle | LRU 关闭空闲连接；新建连接受全局信号量限制 |
| 审计/日志 | 异步有界 channel（如 32k 条）；满时丢弃 debug/info，审计事件采样并计数 `audit_dropped_total`；永不阻塞请求路径 | 丢弃+指标，不阻塞数据面 |
| 指标 label 基数 | 仅枚举/配置内的 rule、policy、provider、action、reason；**禁用 host/identity/path/token 作为 label** | 高基数信息只进审计日志/采样追踪 |
| 快照块/Manifest（增量推送） | 单块解压后 ≤ 8 MiB；Manifest 总未压缩 ≤ 16 MiB（可配）；策略 ≤ 20,000、规则 ≤ 200,000；gRPC 消息 ≤ 32 MiB；zstd 解压并发有界 | 超限 NACK `size_exceeded`/编译期拒绝；块按 digest 去重，只接收缺失块 |
| Gateway 块缓存与 staging | 块缓存 ≤ 32 MiB（当前 manifest 引用的块常驻不淘汰）；staging ≤ 16 MiB；`known_block_digests` 报告上限 512 | 超限拒绝新块并 NACK；manifest 提交后清空未引用 staging；旧块无引用后释放并 `zeroize` |
| gRPC 流缓冲 | tonic 默认 + 显式 `max_decoding_message_size` 32 MiB；channel 有界 | 超限错误/断开；重连指数退避（上限 30s + jitter） |
| 性能剖析端点（可选） | 默认关闭；独立端口 `15091`（仅集群内）；同一时刻仅 1 个 CPU profile、最长 60s、采样率 ≤100Hz、冲突返回 429；堆剖面上限 64 MiB 临时空间（emptyDir sizeLimit）且单并发 | 超限/冲突显式拒绝；剖析结果不落长期磁盘；不阻塞请求热路径 |
| 持续剖析推送（可选 Pyroscope） | 默认关闭；采样窗口 10–60s（默认 60s）；上传队列深度 1、超时 5s、失败丢弃并计数；标签仅低基数（service/component/build） | 剖析后端不可用不影响数据面；预计开销 < 2%（基准验证） |
| 重试 | 上游不自动重试（除可重放请求的 401 刷新一次）；控制面重连退避；无无限重试循环 | 有界 |

**防 panic 与健壮性**：

- 自定义解析器（PROXY v2/TLV、ClientHello SNI、路径规范化、JWT 声明映射、MCP JSON-RPC 提取）全部 safe Rust、显式边界检查、无 `unwrap/expect/panic!` 处理不可信输入；配 property test 与 fuzz。
- 每个连接/请求在独立 tokio task 中执行；task panic 由 JoinHandle 捕获并计数（`task_panics_total`），不会带崩整个进程；但 CI 要求 fuzz/测试中 panic 数为零。
- 禁止在异步 worker 上做阻塞 I/O、磁盘、长 CPU 计算：证书签发/密钥生成放有界 `spawn_blocking`，Secret 不涉及磁盘；token 读取在 redirector 独立进程。
- Rust release 配置：`panic = "unwind"`（避免单 task panic 直接 abort 进程；由监控与测试保证无 panic）；LTO、`codegen-units=1` 可选；`overflow-checks = true`（防整数回绕绕过长度检查）。
- **拒绝 WASM/动态脚本的稳定性理由**（见 §9）。

## 9. 为什么不采用 in-process WASM / 动态插件（回应 Higress 式设计）

Higress 等网关通过 Proxy-Wasm（或类似 WASM 插件）在数据面进程内加载第三方插件，这带来了很强的生态扩展性，但在“长期运行、持有高价值凭证的出口网关”场景下，我们选择明确避开 in-process WASM / 动态脚本：

1. **线性内存与长期内存增长**：WASM 插件运行在宿主管理的线性内存/实例中，内存增长、内存释放时机受插件分配器与实例复用策略影响；长期运行下碎片化、未释放引用、实例池管理错误会表现为缓慢上涨的 RSS，最终 OOM 或性能劣化。修复往往依赖插件作者自觉与宿主精细的回收策略。
2. **共享进程的故障隔离不彻底**：插件 trap/panic、宿主 ABI 不匹配、重入调用、阻塞宿主函数、无限循环/CPU 占用都会影响同进程的所有租户；WASM 沙箱提供内存隔离，但不自动提供公平的 CPU/内存配额与有界资源会计。
3. **生命周期与热更新复杂性**：VM/实例的创建/销毁/复用、编译缓存、配置热更新期间的并发访问，都是长稳 bug 的高发区；Aegress 的策略热更新是**不可变快照的整体原子替换**（`ArcSwap`），不存在插件实例的局部可变状态。
4. **ABI 与依赖漂移**：Proxy-Wasm ABI、SDK 版本、宿主侧扩展（自定义 hostcall）与数据面版本耦合，升级一个插件可能要求整体升级数据面；对一个需要 7×24 稳定运行的出口组件来说，升级与回归成本过高。
5. **凭证安全**：插件与宿主同进程，若允许自定义 hostcall 访问请求/响应/凭证上下文，插件即可读取或外传凭证；审计边界模糊。
6. **我们的需求是封闭的**：L7 黑白名单、精确域名/路径前缀/method、token exchange、凭证注入的语义是有限且可穷举的；用原生 Rust 类型化实现，可在编译期做静态分析、用 fuzz 覆盖解析器、用基准锁定性能，行为完全可预测。

**扩展策略**：

- 新凭证协议 / 新 matcher 作为编译进二进制的 Rust 模块，经代码审查、测试、fuzz 后随版本发布；集群侧只下发**数据**（配置/Secret 值/策略），绝不下发可执行代码。
- 如果未来必须支持第三方动态扩展（如外部数据脱敏/风控），采用**进程外 gRPC 扩展**（类似 ext_authz）：独立 Deployment、独立资源配额、严格超时（毫秒级）与 fail-open/fail-closed 显式配置，并有熔断降级；扩展进程崩溃不会带崩 gateway；v1 不提供该扩展点。

## 10. 可观测性

### 10.1 指标（Prometheus 文本，`/metrics`）

低基数、有界 label：

- `aegress_requests_total{action="allow|deny|error", rule, policy, protocol="http|https|tls_passthrough|tcp"}`
- `aegress_denied_total{reason}`（`no_policy`、`default_deny`、`deny_rule`、`identity_invalid`、`destination_blocked`、`credential_required`、`mcp_batch_unsupported`、`path_invalid`、`host_invalid` 等）
- `aegress_request_duration_seconds`（histogram：上游 TTFB/总耗时/网关内部耗时）
- `aegress_connections_active{listener}`、`aegress_connections_total{listener,result}`
- `aegress_tls_handshake_seconds`、`aegress_tls_leaf_cache_{hits,misses,entries}`
- `aegress_credential_resolutions_total{provider,result="hit|cache_miss|refreshed|error|timeout|circuit_open"}`、`aegress_credential_cache_entries{provider}`
- `aegress_sender_constraint_total{provider,mode="dpop|mtls",result="ok|proof_error|nonce_retry|token_type_mismatch|tls_error|key_error"}`（可选能力启用后才有样本）
- `aegress_snapshot_info{version}`、`aegress_snapshot_apply_total{result="ack|nack"}`、`aegress_snapshot_age_seconds`、`aegress_policy_stale`、`aegress_snapshot_stream_connected`
- **快照增量推送指标**：`aegress_snapshot_blocks_received_total{kind}`、`aegress_snapshot_blocks_reused_total{kind}`（`known_block_digests` 命中）、`aegress_snapshot_block_bytes_received_total{kind}`、`aegress_snapshot_block_cache_bytes{kind}`、`aegress_snapshot_staging_bytes`、`aegress_snapshot_nack_total{reason}`、`aegress_snapshot_missing_block_retries_total`
- **分阶段耗时（瓶颈定位核心指标）**：`aegress_stage_duration_seconds{stage,result}` histogram（stage 仅低基数枚举：`proxy_parse`、`identity_verify`、`tls_preflight`、`tls_mitm_accept`、`http_parse`、`policy_eval`、`credential_resolve`、`upstream_connect`、`upstream_tls`、`upstream_ttfb`、`response_stream`；不含 host/identity label）
- **运行时分片指标**（`tokio-metrics` 周期采样，10s 一次，低开销）：`aegress_runtime_busy_ratio{worker}`（worker 数固定有限）、`aegress_runtime_global_queue_depth`、`aegress_runtime_tasks_active`、`aegress_runtime_blocking_queue_depth`、`aegress_runtime_poll_duration_seconds`
- **资源指标**：`aegress_process_rss_bytes`、`aegress_process_fd_open`、`aegress_allocator_allocated_bytes`、`aegress_allocator_resident_bytes`、`aegress_cpu_seconds_total`（jemalloc stats 可选开启）
- `aegress_audit_dropped_total`、`aegress_task_panics_total`、`aegress_http2_streams_active`

> 所有阶段指标在 v1 就内建（编译期即存在，不依赖 profiling feature），使瓶颈分析可以在不开启采样剖析的情况下先用 Prometheus/火焰图定位方向；profiling 端点用于进一步下钻。

### 10.2 审计事件（结构化 JSON → stdout / 可选 OTLP）

每请求一条（允许与拒绝都记），字段固定、**永不包含凭证值/token/query 值/请求体**：

```json
{
  "ts": "2026-12-26T12:00:00.123Z",
  "type": "egress_decision",
  "request_id": "...",
  "snapshot_version": 42,
  "identity": {"namespace": "team-a", "service_account": "research-agent", "subject": "system:serviceaccount:team-a:research-agent", "issuer": "https://kubernetes.default.svc"},
  "network": {"src": "10.244.1.5:41234", "dst": "203.0.113.10:443", "sni": "api.openai.com"},
  "http": {"host": "api.openai.com", "method": "POST", "path": "/v1/responses", "status": 200},
  "decision": {"action": "deny", "reason": "deny_rule", "policy": "team-a/research-agent", "rule": "deny-openai-admin", "enforcement": "enforce"},
  "credentials": [{"provider": "openai-exchange", "set": "openai-prod", "header": "Authorization", "result": "injected"}],
  "mcp": {"method": "tools/call", "tool": "read_status"},
  "latency_ms": {"total": 132, "upstream_ttfb": 118, "credential": 0},
  "bytes": {"req": 512, "resp": 4096}
}
```

- 对 TLS passthrough 与原始 TCP，只记录无 L7 字段的事件（`action`, `rule`, `sni/dst`, `bytes`）。
- 审计日志 async channel 有界；高负载丢弃低优先级调试日志，审计事件不能反压请求主路径（极端过载时采样并计数，运营方应接 OTLP/日志管道）。

### 10.3 Admin 端点 `:15090`

- `/healthz`：进程存活（liveness）。
- `/readyz`：已加载有效快照且未超过 stale 宽限期、监听器已启动（readiness）；快照过期 → 503，同时新连接被 gateway 拒绝（见 §11）。
- `/metrics`：Prometheus 文本；NetworkPolicy 限制仅监控命名空间可抓取。

### 10.4 性能剖析与瓶颈分析（Profiling，默认关闭、为长期运行预留）

目标：在不牺牲数据面稳定性的前提下，让性能问题可以在生产/预发环境用常见工具（`pprof`、Pyroscope、`perf`、`tokio-console`）定位到函数与阶段，而不是只看到“延迟高”。

**设计预留（v1 即落地的接口与命名）**

1. **独立剖析端口**：gateway 增加可选 admin-debug 监听 `:15091`（仅当 `--profiling-enabled` / Helm `gateway.profiling.enabled=true` 时绑定；`readOnlyRootFilesystem` 下堆 dump 写到 sizeLimit 64Mi 的 `emptyDir` 挂载点，用完即删）。`/healthz`、`/metrics` 保持在 `:15090`，剖析端点永不复用主 metrics 端口。
2. **Cargo feature 与运行时开关**：
   - `profiling`（默认随发布镜像编译，运行时可关）：`pprof-rs` CPU 采样与 pprof protobuf 导出；
   - `jemalloc-prof`：`tikv-jemallocator` 的 `prof` 特性（`prof:true`），支持运行时开关与显式 dump；
   - `tokio-metrics`（体积小，直接纳入常规指标，10s 采样）；
   - `tokio-console` 仅用于 staging/调试构建（需要 `tokio_unstable` + tracing instrumentation），生产镜像不启用 console subscriber。
3. **稳定命名的 trace span（字段不含敏感值）**：`conn.accept`、`tunnel.proxy_v2`、`identity.verify`、`tls.preflight`、`tls.mitm`、`http.request`、`policy.eval`、`credential.resolve`、`upstream.connect`、`upstream.tls`、`upstream.response`；span 字段仅低基数枚举/数值（无 host、路径、身份、token）。OTLP 导出默认采样 1%，慢请求/错误可按阈值采样；`tracing` 宏在编译期保留 span 名称，便于接入任意 trace 后端与 profiling 关联（通过 `request_id` 仅用于运维关联，不进入高基数指标 label）。
4. **分阶段耗时指标**（§10.1）与**慢请求日志**（超过阈值记录各阶段微秒数与字节数，不记录 body/header 值）从 v1 内建——这是“不打开 profiling 也能先定位瓶颈”的第一层。

**剖析端点（`:15091`，默认关闭）**

| 端点 | 方法与限制 | 说明 |
| --- | --- | --- |
| `/debug/pprof/profile?seconds=N` | GET；`N` 1–60（默认 30）；同一时刻仅 1 个 CPU profile，冲突返回 429 | `pprof-rs` SIGPROF 采样（默认 99Hz，可配 10–100Hz）；返回标准 pprof protobuf，可直接用 `go tool pprof` 或 Pyroscope/Alloy 火焰图查看 |
| `/debug/pprof/heap` | GET；单并发；dump 大小上限 64 MiB；`jemalloc-prof` feature | 触发 jemalloc heap profile（pprof protobuf：栈 + 分配大小，不包含原始内存内容）；返回后立即删除临时文件 |
| `/debug/pprof/runtime` | GET；小 JSON | 当前活跃连接数、inflight 请求、缓存条目数、runtime worker 指标快照（与 `/metrics` 数值一致，便于现场排查） |
| `/debug/pprof/tokio`（仅 staging） | GET；`tokio-console` 端口独立（如 6669，仅调试构建） | 查看任务轮询耗时、调度延迟、阻塞池情况；生产默认不编译 |
| `/debug/pprof/symbol` / `/debug/pprof/trace` | 不提供（非 Go 进程） | Rust 符号由带 debug symbols 的二进制/单独 debuginfo 提供 |

- 访问控制：`:15091` 仅绑定 Pod IP（非 hostPort），NetworkPolicy 只允许可观测/调试命名空间；可选 `Authorization: Bearer <profiling-token>`（来自 Secret，放置于调试命名空间，不挂载到沙箱）；所有剖析请求记录一条审计日志（操作者身份来自请求来源 IP/token 标识、端点、时长），不做匿名公网暴露。
- **敏感性**：CPU/heap profile 只暴露函数名、栈与分配大小；生产环境仍视为调试数据（可能暴露内部模块名/代码路径），不得写入用户可读存储。禁止把 core dump/内存 dump 暴露为可下载端点。
- **对请求路径无侵入**：剖析采集运行在独立阻塞线程或采样信号上下文，结果 buffering 有界；上传/响应不占用数据面 worker；冲突/超时/后端故障只影响剖析请求本身。

**工具链（按语言/层次）**

| 层次 | 工具 | 用途 |
| --- | --- | --- |
| Rust CPU | `pprof-rs` + `pprof` protobuf；`cargo flamegraph`（bench/本地）；Linux `perf`/`bpftrace`（host 级） | CPU 热点函数与火焰图；TLS 握手、加解密、JWT 验签、路径/策略匹配、MCP JSON 解析、allocator 热点 |
| Rust 内存 | jemalloc stats（`/metrics`）+ jemalloc heap profile；`tokio-metrics` alloc/任务指标 | RSS 增长、碎片化、泄漏、缓存上限、分配热点 |
| Rust 异步运行时 | `tokio-metrics`（生产）；`tokio-console`（staging） | worker busy ratio、全局队列、调度延迟、阻塞池（证书签发/阻塞任务）排队 |
| Rust 分配器 | `tikv-jemallocator`（默认 arena 配置，可按 CPU 数设 arena 上限） | 多线程分配竞争；`MALLOC_CONF` 由启动参数/配置白名单控制（不接受用户任意输入） |
| 追踪 | `tracing` span + OTLP（采样）；审计事件 `latency_ms` | 跨阶段延迟归因；与慢请求日志/阶段 histogram 对齐 |
| 构建 | release 保留必要符号信息（`debug = "line-tables-only"` 或发布配套 `.dwp`/debuginfo 工件；`RUSTFLAGS="-C force-frame-pointers=yes"` 供 `perf`/eBPF 符号化），`panic=unwind`、`overflow-checks=true` | 使采样栈可读，同时不影响功能二进制发布（debuginfo 作为独立工件） |
| 持续剖析 | **Pyroscope 兼容推送**（Phase 1.5 可选项）：周期收集 CPU（`pprof-rs`，默认 60s 窗口）与必要时的 heap profile，上传到 `pyroscope.<ns>.svc` HTTP ingest（pprof 格式），标签仅 `service=aegress-gateway`、`component=gateway`、`pod`（可选）；上传队列深度 1、超时 5s、失败丢弃计数 | 跨副本/跨时间对比火焰图；无需在节点安装 eBPF agent；或由集群级 Pyroscope Alloy 直接抓取 `:15091` pprof 端点作为替代 |
| 基准 | Criterion（本地/CI）+ 可选 `pprof` 生成火焰图；`perf record` | 基准回归与热点分析；基准输出不提交大型 profile 文件 |

**瓶颈分析 playbook（告警/慢请求 → 下钻路径）**

| 现象 | 第一步（生产安全） | 第二步（需开启剖析） |
| --- | --- | --- |
| LLM/普通请求延迟高 | `aegress_stage_duration_seconds` 定位阶段（`tls_mitm_accept` / `credential_resolve` / `upstream_ttfb` / `response_stream`）与 `aegress_request_duration_seconds` | 慢请求 trace/日志看阶段细节；若是 CPU 热点则 `:15091/debug/pprof/profile` 看火焰图 |
| CPU 高 | `process_cpu_seconds_total`、`aegress_runtime_busy_ratio`、请求量/QPS | CPU profile（采样 30s）+ 火焰图；关注 TLS crypto、JWT 验签、MCP JSON 解析、路径规范化 |
| RSS 持续上涨/内存 | 缓存条目指标（token/leaf/dns cache）、并发连接数、`allocator_resident_bytes`、`process_rss_bytes` 趋势 | jemalloc heap profile + `jemalloc stats`；核对是否有未设上限的新 map/队列（soak 自动告警） |
| 延迟长尾/调度慢 | `runtime_poll_duration_seconds`、全局队列深度、阻塞池队列、TLS 握手/证书签发并发上限 | `tokio-console`（staging 复现）或 `perf` off-CPU/sched 分析；检查阻塞池是否被 keygen/DNS 占满 |
| 凭证换取慢/失败 | `credential_resolutions_total{result}`、`credential` 阶段耗时、熔断指标 | 区分 IdP 延迟（`credential_resolve` 中 exchange 部分）与缓存命中率；对照假 IdP 基准 |
| 连接/文件描述符 | `connections_active`、`connections_rejected_total`、`fd_open`、上游连接池命中/淘汰 | 检查连接池上限、半关闭处理、慢客户端导致响应流阻塞 |
| 内存拷贝/流式放大 | SSE/大 body 场景 `process_rss_bytes`、`response_stream` 耗时、CPU | 火焰图定位 copy/序列化热点；核对是否误进 body 缓冲（LLM 路径应无 body 解析） |
| 启动/快照应用慢 | `snapshot_apply_total`、`snapshot_age_seconds`、gateway 启动耗时 | 剖析反序列化/索引构建（阻塞池）与叶证书缓存预热 |

**CI/发布要求**

- PR 基准回归（Criterion）阈值不劣化；CPU profile 火焰图保存为 CI 工件（可选，仅人工触发），不进入代码仓库；
- soak 测试收集 `/metrics` 与周期性 CPU/heap profile 样本，作为长期稳定性证据；
- 发布说明中披露 profiling feature 默认状态与 overhead 测量值（目标：CPU 采样开启时单核开销 < 5%、持续 Pyroscope 推送 < 2%，均以基准实测为准）。

## 11. 快照应用、块缓存与一致更新

- 快照由控制面经 **mTLS gRPC 双向流 watch** 增量推送（见设计 04 §6）：控制面发送 `SnapshotBlock`（仅 gateway 缺失的内容寻址块，按需 zstd 压缩）与 `SnapshotManifest`（`version`、`valid_until`、`manifest_digest`、`blocks[]`、总量）；数据面不直接 watch Kubernetes API。重连时 Hello 携带 `last_applied_version` 与 `known_block_digests`（最多 512 个）。
- **块接收与 staging**：`SnapshotBlock` 在阻塞池解压（zstd，按 `uncompressed_size` 限额以防解压炸弹、并发受限），校验长度与 `digest = SHA-256(uncompressed_bytes)`、kind 合法；已存在于块缓存或 staging 的同 digest 块直接丢弃（幂等）。未知块进入 staging（与缓存合计 ≤ 32 MiB）；未被已提交 manifest 引用且超过 30s 或超限的 staging 块按 LRU 丢弃；块只存内存、不落盘。
- **Manifest 校验与原子应用**：收到 `SnapshotManifest` 后：
  1. 校验 schema、`manifest_digest`（对按 digest 排序的 BlockRef 列表 + version + schema 计算）、总未压缩大小 ≤ 16 MiB、单块 ≤ 8 MiB；
  2. 确认所有 `BlockRef` 的块都在块缓存或 staging 中；缺失则 NACK `missing_block` 并附 `missing_digests`（保持旧运行时）；
  3. 校验版本：`version > current`，或 `version == current` 且 `manifest_digest` 与当前相同（此时只更新 `valid_until` 并 ACK，不重建运行时）；低于当前版本 NACK `version_regression`；同版本不同 `manifest_digest` NACK `invalid_bundle`；
  4. 在阻塞线程池按块类型反序列化并构造新的 `Runtime { policy_index, credential_configs, tls_material, jwks, manifest_version, manifest_digest }`，所有块以 `Arc` 引用；
  5. 构造成功后 `ArcSwap::store(Arc::new(runtime))` 原子切换；新 manifest 引用的 staging 块转入块缓存并 pin 为“当前引用”；未被引用的块立即移除（在途请求通过 `Arc<Runtime>` 继续持有旧块直至完成，最后一个引用释放时 `zeroize` 敏感块缓冲）；`valid_until = manifest.valid_until`；发送 `SnapshotAck{version, manifest_digest}`。
- 任何校验/反序列化/构建失败 → NACK（附 reason；缺块附 `missing_digests`），保持旧运行时并递增 `aegress_snapshot_nack_total{reason}`；控制面对 `missing_block` 补发同版本缺失块一次（不递增 version）。连续 NACK 或断流进入 stale 流程。
- **续租**：控制面在版本未变时只发送 `LeaseRenewal{version, valid_until}`；gateway 仅当 version 等于当前运行时更新 `valid_until` 并 ACK（复用 `SnapshotAck`）；版本不一致则忽略并等待 manifest。
- **一致性**：每次请求在开始时 `load()` 一次当前 `Runtime` 并贯穿该请求（PDP 与 CDP 使用同一版本、同一块集合，避免策略与凭证配置混用不同版本）。
- **stale 策略**：`valid_until`（默认 = 接收时间 + 5 分钟，控制面每 1–2 分钟续租）。超过后：`/readyz` 返回 503；新连接/新请求按 `stale_snapshot_policy`（默认 `deny`，返回 503 `policy_stale`）处理；已有连接不再接受新请求。`allow` 仅作为显式、不推荐的兼容选项并在指标中持续告警。
- **中间 CA / 服务证书轮换**：新证书随 `GATEWAY_TLS` 块 + 新 manifest 到达（或先经同一流的 `EnrollmentMaterial` 热替换 TLS 配置后在下一次 manifest 生效）；新 TLS 握手使用新证书；旧证书在有效期内继续被客户端信任（root 未变）。服务证书带 `not_after`，gateway 在过期前 1/3 生命周期经同一流发 `RenewalRequest`。
- **凭证配置更新**：provider/credential 变化使对应 `CREDENTIAL` 块 digest 变化；refresh token 旋转通常只新增/替换一个很小的 `CREDENTIAL_TOKEN` 块；已删除 provider 的块不再出现在新 manifest，切换后不可达并在无引用后释放；启用 `senderConstraint` 的 provider 在密钥/证书/约束模式变化时按 provider generation 清空旧 token cache 条目。
- **增量推送收益场景**：策略变更只重发受影响 namespace 的 `POLICY` 块；单个 Secret 轮换只重发该 provider 的 `CREDENTIAL` 块；SSO access token 刷新只重发一个小 `CREDENTIAL_TOKEN` 块；单个 gateway 续签只重发其 `GATEWAY_TLS` 块；gateway 重连/leader 切换通过 `known_block_digests` 跳过已持有块。

## 12. 性能与稳定性验证计划（目标，待实现后基准验证）

> 以下为设计与验收目标，不是已验证数字。

| 项 | 目标 |
| --- | --- |
| 小请求吞吐 | 单副本 ≥ 10k req/s（keep-alive、命中缓存、TLS 复用；硬件相关，基准给出曲线） |
| 延迟开销 | 同节点 DaemonSet 模式 p99 代理自身开销（不含上游、不含首次 TLS 握手）≤ 2ms；Service 模式额外网络跳数如实报告 |
| 首次 MITM 握手 | 叶证书缓存命中时握手不触发签名；未命中时 ECDSA P-256 签发在阻塞池完成，单次 p99 ≤ 1ms（参考目标） |
| 内存 | 稳态基准下每 1k 空闲连接 RSS 增量可测；缓存均达上限时 RSS 有界 |
| 长稳 | 24h soak（持续流量 + 策略/凭证/证书轮换 + 身份与 host 扰动 + IdP 故障注入）：RSS 增长 ≤ 5%，无 fd/任务泄漏，无 panic，错误率符合预期 |
| 发送方约束（可选能力） | DPoP proof 生成（ES256）p99 ≤ 0.2 ms/请求；mTLS 连接复用命中时无额外握手；证明失败/不匹配场景 100% fail-closed；nonce 重试 ≤ 1 次 |
| LLM / SSE 快速透传 | 不随 body 大小增长内存（10 MiB 流式请求/响应 RSS 增量与 1 KiB 请求处于同一量级）；SSE 每块响应即时转发；无 JSON 解析的 LLM 路径 CPU 开销 ≤ 5% 单核@10k rps（基准确定） |
| 故障韧性 | 控制面断开 ≤ 宽限期：继续服务；超过宽限期：503 且 `/readyz` 失败；恢复后自动重连并只补缺失块 + 最新 manifest 后应用；IdP 故障时仅受影响凭证请求 503，其余策略正常 |
| 增量快照与推送体积 | 单 namespace 策略变更仅重发该 `POLICY` 块 + manifest；单个 Secret 轮换仅重发对应 `CREDENTIAL` 块；SSO token 刷新仅重发小 `CREDENTIAL_TOKEN` 块；gateway 重连/leader 切换通过 `known_block_digests` 跳过已持有块；zstd 压缩比与压缩 CPU 开销在基准中测量；块缓存/staging 达上限时 RSS 有界 |

测试计划：单元测试 + property test（解析器、规范化、匹配器、块 digest/确定性编码）+ fuzz（PROXY v2/TLV、ClientHello、path、JWT 映射、MCP JSON、zstd 压缩块与畸形 Manifest）+ 本地集成测试（真实 rustls TLS 上游、假 IdP、假控制面流：块增量推送/缺块 NACK 补发/重连跳过已知块/zstd 解压上限/缓存逐出）+ 混沌（断流/慢流/NACK/超时/leader 切换后块重建）+ 24h soak（nightly/手动）+ 基准（Criterion，含压缩与块复用）。跨平台：核心 crate 在 Windows/macOS 可测，Linux 专属 crate（redirector/init）在 Linux CI 实测（kind + Cilium e2e）。
