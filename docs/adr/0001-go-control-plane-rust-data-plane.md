# ADR-0001：Go 控制面 + Rust 数据面，经 mTLS gRPC watch 推送快照

- 状态：Proposed（Phase 0 设计评审中）
- 日期：2026-12-26
- 相关：[设计 00 §2](../design/00-overview.md)、[设计 03 §1–§2](../design/03-data-plane.md)、[设计 04 §2、§6](../design/04-control-plane-and-cilium.md)

## 背景

Aegress 面向 **Agent 沙箱与运行时** 的出站路径：既要与 Kubernetes API/CRD/Admission/CA 深度集成，又要在每个节点、每个沙箱 Pod 旁长期驻留 Rust 代理组件（gateway、redirector、init），承载 L7 解析、TLS MITM/passthrough、策略匹配与凭证换取/缓存。团队明确了两点约束：

1. 控制面与 Kubernetes API 交互走 Go，数据面走 Rust；
2. 控制面到数据面的策略变更通过 **gRPC 或类似 watch 的推送** 下发，而不是让数据面逐请求回调控制面或直接 watch Kubernetes API。

数据面需要满足 7×24 长期运行、高周转沙箱并发接入、内存与延迟可预测、无动态插件（见 ADR-0002）等要求。

## 决策

1. **控制面使用 Go**（`aegress-controller`，控制器/Webhook/CA/注册/快照编译/gRPC 服务/可选 Refresh Manager）：直接使用 controller-runtime、client-go、`crypto/x509`、gRPC-Go，降低 Kubernetes 生态集成与准入/证书处理的实现风险。
2. **数据面使用 Rust**（`aegress-gateway`、`aegress-redirector`、`aegress-init`，共享 `aegress-common`/`aegress-policy`/`aegress-credential` crate）：tokio + hyper + rustls + rcgen + tonic/prost + secrecy/zeroize；代理/策略/凭证 crate 禁止 `unsafe`，自定义解析器 safe Rust + fuzz。
3. **策略分发采用 mTLS gRPC 双向流 watch + 内容寻址分块的增量推送**：
   - controller leader 编译**内容寻址块（block-level CAS）+ `SnapshotManifest` 提交**的版本化快照：块按 `POLICY`（namespace）、`CREDENTIAL`（provider）、`CREDENTIAL_TOKEN`（SSO access token）、`IDENTITY_JWKS`、`GATEWAY_TLS`（每 gateway）拆分，`digest = SHA-256(uncompressed_bytes)`，zstd 压缩；manifest 带单调递增 `version`、`manifest_digest`、`valid_until`、块引用列表；
   - 数据面启动时经 TLS + bootstrap token `Enroll` 取得证书，之后以 serving 证书作客户端证书建立 mTLS 双向流 `WatchSnapshots`（`:10444`），发送 Hello（`last_applied_version`、`known_block_digests`），持续发送 ACK/NACK、心跳与续签请求；
   - 控制面只推送 gateway 缺失的块（脏块/新块），随后发送 `SnapshotManifest` 作为提交点；未变化块跨版本、跨 gateway、跨 leader 重启复用；版本未变时只发 `LeaseRenewal{version, valid_until}`；慢消费者队列深度 1，过慢则断流；数据面校验块摘要与 manifest 后以 `ArcSwap` 原子替换运行时；
   - 缺块/校验失败 NACK（可附 `missing_digests`，控制面补发同版本缺失块一次）并保留旧快照；断流或超过 `valid_until`（默认 5 分钟，每 2 分钟续租）后新请求 fail-closed（503 `policy_stale`）。
4. **数据面零 Kubernetes API 依赖**：gateway、redirector、init 不链接或携带任何 Kubernetes client/informer；所有 Kubernetes 元数据（JWKS、Secret 值、CRD 编译结果、证书）都经快照或 Enroll 获得。沙箱身份 token 由 kubelet projected volume 直接投射给 redirector，不经过控制面。
5. **Leader 单写者 + 专用入口**：编译、版本号、CA、Refresh Manager 与 gRPC 推送仅由 leader 执行；其余副本热备并服务无状态 Admission Webhook（`:10443`）。gateway 通过 selector 只选 leader 的 Service（leader 给自己 Pod 打 `aegress.io/snapshot-leader=true` 标签）连接 `:10444`。

## 理由

- **语言分工匹配问题域**：Kubernetes 控制面生态以 Go 为主（controller-runtime、client-go、admission、`crypto/x509`）；数据面热路径需要严格内存控制、无 GC 抖动、无进程内动态插件，Rust 的 `ArcSwap` + 有界数据结构 + 编译期类型检查更合适。
- **gRPC watch 推送优于“数据面直连 K8s API”**：数据面若直接 watch CRD/Secret，需要给 gateway 授予读 CRD 与 Secret 的 RBAC（高价值凭证暴露面扩大）、每个 gateway 建立 API Server watch、并把编译/冲突校验逻辑复制到 Rust。由 Go 控制面集中编译、校验、分配版本并以块级增量快照推送，使 gateway 保持无状态、零 K8s 权限、策略语义（deny 优先、无效策略排除）只在 Go 编译期与 Rust PDP 各实现一次（语义测试共享用例）。
- **内容寻址分块 + Manifest 提交 + 压缩**：按 `POLICY`/`CREDENTIAL`/`CREDENTIAL_TOKEN`/`IDENTITY_JWKS`/`GATEWAY_TLS` 拆分后，单次策略/Secret/Token 变化只需重发 1–3 个小块 + manifest；块级 CAS 让未变化块跨版本、跨 gateway、重连与 leader 切换复用（gateway 在 Hello 中报告 `known_block_digests`）；zstd 降低传输体积；manifest 提交保持整体原子切换，无需逐资源 diff 状态机。版本单调防止旧快照回放；`valid_until` 使控制面长时间不可用时明确进入 fail-closed。
- **双向流**：ACK/NACK、缺块请求、心跳、续签请求与块/manifest 推送共用一条 mTLS 连接，gateway 无需暴露入站端口，controller 能实时感知每个 gateway 的应用版本块集合与健康状态。
- **Leader 单写者**：版本号、CA 签发与 refresh token 轮换都需要单一写者保证顺序与一致性；Webhook 无状态可全副本服务，兼顾准入高可用。

## 后果

- 正面：数据面零 K8s RBAC；策略/凭证/证书热更新无需重启 gateway（只重发脏块）；控制面故障有明确宽限与过期语义；ACK/NACK 可观测；gateway 重启后通过 `last_applied_version` + `known_block_digests` 只补缺失块与最新 manifest 快速收敛。
- 负面/约束：
  - 快照包含凭证材料（以支持对应 provider 流程），**v1 广播到所有 gateway**，节点/gateway 被攻破的影响面较大；后续需要按 namespace/策略分片或拆独立 CDP 服务（见设计 05 风险登记）。
  - leader 单点承担全部推送；需监控容量（目标 1000 gateway / 16 MiB manifest / 2m 续租）并在 Phase 1.5 评估分片或非 leader 转发。
  - leader 切换期间 gateway 依赖 `valid_until` 继续服务，切换耗时需小于快照 TTL（建议 TTL 5m，Lease 15s）。
  - 分块/压缩/缓存引入额外状态：controller `BlockStore`（≤64 MiB）、gateway 块缓存（≤32 MiB）与 staging（≤16 MiB）均需内存上限、逐出/`zeroize` 与 fuzz 畸形块/Manifest；zstd 解压占用 CPU 并需防解压炸弹；大 namespace 的 `POLICY` 块可能接近单块上限（8 MiB），需监控并按需 Phase 1.5 再细分。
  - 数据面不主动发现 JWKS 更新，`kid` 未知时只能请求控制面刷新并等待新 manifest/块，新增密钥生效有一跳延迟（期间请求拒绝，安全优先）。

## 考虑过的备选方案

| 方案 | 不采纳原因 |
| --- | --- |
| 控制面与数据面都用 Go | 数据面长期运行（无 GC 抖动、严格有界内存）、TLS/HTTP/代理栈性能与内存可控性弱于 Rust；无法复用 Rust 生态的编译期安全约束 |
| 控制面与数据面都用 Rust | Kubernetes controller-runtime/client-go/Admission 生态与 `crypto/x509` 集成成本高；控制器迭代速度慢于 Go |
| 数据面直接 watch Kubernetes API / CRD | 需给每个 gateway 读取 CRD/Secret 的 RBAC；凭证暴露面扩大；数据面复杂度与 API Server 负载显著增加；策略校验逻辑双实现 |
| 控制面通过 REST 轮询下发快照 | 变更延迟与轮询负载不可控；难以表达实时 ACK/NACK、心跳与续租；push 语义更符合 watch 模型 |
| 使用 xDS / Envoy 作为数据面 | 引入 Envoy 与 xDS 生态依赖；策略/凭证扩展通常依赖 WASM/CEL/ext_proc，与“无进程内动态插件、Rust 原生数据面”决策冲突；Aegress 需要 MCP/凭证经纪等自定义逻辑 |
| 所有副本各自编译并服务快照流 | 版本号单调性/一致性难以保证（缓存滞后会导致回退），除非引入共享存储；增加分布式协调复杂度 |
| 每次变化全量重发完整快照 | 推送体积与 gateway 解压/反序列化开销随快照大小线性增长（凭证/策略/Token 频繁轮换时尤甚）；大集群 fan-out 带宽压力大。块级 CAS 增量在保持 manifest 整体原子性的同时解决体积问题 |
| 字节级二进制 delta（xdelta/bsdiff 类） | 需要维护上一版本基准与逐流 diff 状态，CPU/内存高，失败恢复与安全边界复杂；块级内容寻址已能获得主要收益 |
| 块缓存/BlockStore 落盘 | 凭证块包含 Secret/Token 材料，落盘扩大泄漏面与清理复杂度；内存上限足够（32–64 MiB），重启通过 `known_block_digests`/重建恢复 |

## 参考

- [设计 00：总体架构与请求全链路](../design/00-overview.md)
- [设计 03：Rust 数据面、透明拦截与长期运行稳定性](../design/03-data-plane.md)
- [设计 04：Go 控制面、gRPC 快照推送与 Cilium 集成](../design/04-control-plane-and-cilium.md)
- [调研：参考项目与标准](../research/01-landscape.md)
