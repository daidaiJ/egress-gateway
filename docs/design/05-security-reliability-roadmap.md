# 设计 05：安全、可靠性与路线图

> 状态：Draft for review。相关：[总体架构](00-overview.md)、[身份与凭证](01-identity-and-credentials.md)、[L7 策略模型](02-policy-model.md)、[Rust 数据面](03-data-plane.md)、[Go 控制面与 Cilium](04-control-plane-and-cilium.md)、[ADR 目录](../adr/README.md)。

## 1. 安全边界与资产

Aegress 部署在 **Agent 沙箱与运行时** 的出站路径上，默认假设沙箱内运行的是不可信代码（可能受 prompt injection 操纵、可能主动探测网络）。安全模型保护下列资产：

| 资产 | 所在位置 | 保护目标 |
| --- | --- | --- |
| 上游凭证：access token、static secret、client secret/私钥、DPoP 证明私钥、mTLS 客户端证书私钥、refresh token | gateway 内存（CDP）与控制面 Secret；refresh token 仅控制面 leader 内存 | 沙箱代码不可读、不可落盘、不进日志/审计/指标；不被用于未授权目的地 |
| 域内身份 token（projected ServiceAccount token） | kubelet 投射卷，仅挂载到 redirector 容器；gateway 仅在 PROXY v2 TLV 中接收 | 短 TTL、受众绑定、不可当 Kubernetes API token 或下游凭证使用 |
| CA 私钥（Control Root CA、Workload Root CA） | 控制面 Secret（建议 KMS/HSM 加密） | 不被 gateway、沙箱或普通控制器副本读取；轮换可控 |
| Gateway 私钥（serving key、MITM 中间 CA key） | 仅 gateway 进程内存 | 不出进程、不落盘、不进快照/日志 |
| 策略与快照完整性 | 控制面编译 → mTLS gRPC → gateway `ArcSwap` | 不可降级、不可重放到旧版本、不可部分生效 |
| 审计与指标 | gateway stdout/OTLP、Prometheus | 可追溯（脱敏后的身份/规则/动作）；不泄漏凭证值与请求体 |
| 沙箱业务数据（含 LLM 请求/响应内容） | 端到端经过 gateway 但仅供转发 | **不解析、不缓存、不记录、不改写**；Aegress 不承担内容安全/guardrail 职责 |

**信任边界**：

```text
[沙箱代码/应用容器] --(Pod netns iptables | Cilium CNP)--> [redirector sidecar] --(TLS 服务端认证 + PROXY v2 + TLV 0xE0 JWT)--> [gateway PDP/CDP] --(严格上游 TLS)--> [上游 API / MCP / IdP]
                                                                                              ▲
                                                                                              │ mTLS gRPC watch（快照推送）
                                                                                       [Go 控制面（leader）] <-- watch --> [Kubernetes API / Secrets]
                                                                                              │
                                                                                              └──(TLS)--> [企业 IdP / JWKS]
```

Aegress 不保护：容器运行时/内核逃逸（由节点安全、gVisor/Kata 等沙箱边界负责）、企业 IdP 自身被攻破、上游服务的漏洞、LLM 输出内容本身的安全性。

## 2. 威胁模型（Agent 沙箱场景）

| 编号 | 威胁/攻击面 | 场景与影响 | 缓解措施 | 残余风险与后续 |
| --- | --- | --- | --- | --- |
| T1 | 沙箱代码/prompt injection 读取凭证 | Agent 被诱导执行任意命令读取环境变量/文件系统，企图窃取长期 API Key 或 token | 沙箱容器**没有任何真实凭证**；身份 token 卷只挂载到 redirector；凭证只在 gateway 内存；CA 信任注入不包含 Control CA；上游 401 不无脑重放 | 若沙箱获得 Pod 内任意代码执行，仍可经 gateway 发出**被策略允许**的请求（本来就是设计目标）；可逐请求审计并加限流（Phase 1.5+） |
| T2 | 绕过 gateway 直连外网/元数据 | 沙箱显式连接外部 IP、UDP QUIC、IPv6、或访问云 metadata | `aegress-init` 在 Pod netns 安装 iptables REDIRECT + 阻断未标记 QUIC/IPv6；**Cilium CNP 仅允许 DNS + gateway 15080**（L4 层兜底）；gateway 拒绝 loopback/link-local/metadata；Cilium deny 策略额外阻止 metadata CIDR | 若集群未正确部署 CNP/未生效，Pod 内 iptables 可能被具备 `NET_ADMIN`/`privileged` 的应用容器改写——因此文档要求应用容器不得拥有这些能力，并依赖 CNP 外层护栏 |
| T3 | 凭证泄漏到日志/指标/审计/core dump | access token、client secret、DPoP proof 私钥出现在日志、Prometheus label、审计事件或崩溃转储中 | `secrecy`/`zeroize`、`Debug` 脱敏、不记录 body/header 原值、审计仅记录 provider 名与结果；指标 label 低基数白名单；镜像非 root、禁用 core dump（容器安全上下文/ulimit）；CI 加“金丝雀凭证扫描”测试 | 运维方自建的日志管道若收集了错误内容可能放大风险；通过文档与最小字段集约束 |
| T4 | 凭证被注入到错误目的地（confused deputy / host 伪造） | 通过 `Host`/SNI 伪造、路径规范化差异、重定向或 `--resolve` 让 gateway 把凭证发往攻击者控制的服务 | 凭证规则要求**精确 host** 且必须被同一 `EgressPolicy` 的 allow 规则覆盖；`Host`/path 严格规范化并拒绝 `%2F`/`%5C`/反斜杠/NUL；上游 TLS 严格校验证书；不跟随 HTTP 重定向；客户端自带 `Authorization` 被剥离；不把 `Proxy-Authorization`/`X-Aegress-*` 转发给上游 | **passthrough 与明文 HTTP 的目标绑定**（见 T11）需在 v1 强制（设计 02 §3.10） |
| T5 | 上游 401 重放副作用 / 刷新竞争 | 请求已被上游处理但返回 401，网关自动重试导致重复扣费或重复写操作；多副本并发刷新导致 refresh token 作废 | 401 刷新重试仅限“无 body 或 body 已在限额内缓冲且可安全重放”的请求，最多一次并有最小强制刷新间隔；refresh token 由控制面 leader 单写者刷新 + Secret 乐观锁 | 大 body 流式请求收到 401 时直接返回上游响应（用户需重试）；IdP 在“刷新成功但回写失败”窗口的令牌丢失（§设计 04 §7）需人工重新授权 |
| T6 | Gateway 进程被攻破（高价值目标） | 攻击者拿到 gateway 容器权限，读取内存中的凭证并访问所有允许的上游 | 最小镜像（distroless/static）、非 root、只读根文件系统、无 shell、drop ALL caps、无 Kubernetes API 权限；凭证仅内存且短 TTL；按身份隔离缓存；NetworkPolicy 限制入站；TLS 上游/控制面严格校验；可选发送方约束（DPoP/mTLS）使被导出的 token 无法在别处重放 | Gateway 内存中持有所有可见 provider 凭证（v1 快照全量广播）；缓解：独立部署、节点隔离、最小权限、审计告警、Phase 1.5+ 评估按 namespace/策略分片下发与独立 CDP 服务 |
| T7 | 控制面被攻破（最高价值：CA 根密钥 + 全部 Secret） | 攻击者获得 controller 权限，可签发任意证书、读取全部凭证 Secret、推送恶意快照 | controller 不暴露公网；最小 RBAC；Secret 读取可用 `--watch-namespaces` 收紧；CA 私钥存 Secret 且建议 KMS/HSM 加密；leader 才使用 CA 私钥；审计 API 访问；镜像加固与供应链签名；凭证控制器拆分作为演进取向 | 控制面本身就是信任根；高保障集群需要独立节点池、etcd 加密、KMS/HSM 与严格 API 审计；bootstrap token 为静态 Secret（可演进为 SA token + TokenReview） |
| T8 | 快照通道被 MITM/重放/降级 | 篡改或回放旧快照以放宽策略、注入恶意凭证 | mTLS 双向认证（Control CA 签发双方证书）；gateway 校验 controller 证书与 ServerName；controller 校验 gateway 客户端证书与注册表；版本单调递增 + digest SHA-256 + `valid_until`；TLS 1.3 优先，禁止明文回退；数据面不直接 watch K8s API | 被攻破的 controller 可以合法推送任何快照（信任根）；通过 T7 措施保护控制面 |
| T9 | IdP 不可用/被攻破/令牌被撤销延迟 | IdP 故障导致所有需换取的请求失败；token 泄露后在过期前可用 | 每 provider 独立超时/并发/熔断，故障只影响依赖该 provider 的 allow 请求（返回 503，不转发）；access token 短 TTL + `maxTtl` 上限；RFC 8707 resource 限制受众；可选 DPoP/mTLS 约束；stateless JWT 的吊销延迟用短 TTL + 可选 TokenReview（Phase 1.5）缓解 | IdP 完全不可用期间，新换取/刷新的请求 503（设计上 fail-closed）；滚动更换 refresh token 需人工介入（T5） |
| T10 | SSRF / 访问元数据与集群内部敏感端点 | 沙箱诱导 gateway 访问 `169.254.169.254`、`127.0.0.1`、集群 API、链路本地地址 | gateway 建连前拒绝 loopback/link-local/multicast/unspecified/metadata 地址（`destination_blocked`）；默认拦截端口 80/443；hostless 原始 TCP 规则必须显式 `ports`/`destCIDRs`；Cilium CNP 只允许 gateway 15080 + Cilium metadata deny | gateway 到上游的 443 出站按策略允许；如上游需要访问内部地址，必须显式 `destCIDRs` 并在策略评审中批准 |
| T11 | SNI/Host 伪造绕过白名单（passthrough 与明文 HTTP） | 客户端连接攻击者自有 IP，但发送允许域名的 SNI 或 `Host` 头；TLS passthrough 不解密、明文 HTTP 无证书校验，导致数据外带到未授权 IP | 设计 02 §3.10：passthrough 必须配置 `destCIDRs` 或 `destinationBinding: resolveHost`（gateway 解析 host 并确认 `orig_dst` ∈ 解析结果，缓存 30s，失败 fail-closed）；host-based 明文 HTTP allow 同样校验；HTTPS MITM 由严格上游证书校验天然绑定域名 | `resolveHost` 依赖 gateway DNS 视图与 Pod 一致（拆分 DNS/自定义 resolver 场景需验证）；待确认是否 v1 即强制 |
| T12 | 请求走私/头注入/路径穿越 | `Content-Length` 与 `Transfer-Encoding` 冲突、重复 Host、CRLF 注入、`/v1/../admin`、`%2e%2e`、`%2F` 绕过路径前缀、HTTP/2→HTTP/1.1 转换差异 | hyper 严格解析；拒绝非法 Host/重复 Host/控制字符；拒绝 `%2F`/`%5C`/反斜杠/NUL 与越根 `..`；路径段边界匹配；剥离 hop-by-hop 与内部头；HTTP/1.1 Upgrade 在 MITM 下 501；MCP batch 直接 403；不使用正则/通用表达式匹配 | 依赖 hyper/rustls 安全更新；CI 用 fuzz 与回归用例覆盖已知走私变体 |
| T13 | MCP 工具策略绕过 | 用 JSON-RPC batch、超大 body、非 JSON content-type、嵌套对象 `params.name` 或别名绕过工具级 allow/deny | 存在 mcp 规则时：batch 直接 403；只接受单 JSON-RPC 2.0 对象；body 超限/非法 JSON 时带 mcp 条件的规则不命中（allow 不成立 → 默认拒绝）；`params.name` 仅取字符串；err on the side of deny | 工具发现列表过滤（`tools/list` 响应过滤）Phase 1.5；SSE/Streamable HTTP 的 MCP 语义仅按 HTTP 规则覆盖 |
| T14 | 注入组件被篡改/供应链 | 恶意镜像、init 失败但 Pod 继续运行、redirector 权限过大 | 镜像 digest 固定 + 可选签名验证；webhook 为唯一注入源；init 任一步失败非零退出 → Pod 不启动；redirector 仅持自己的 SA token 卷与最小能力；Kubernetes Pod Security Standards（非 root/只读根/seccomp）；release 产出 SBOM | Kubernetes 集群管理员本身是信任根；节点被攻破不在范围内 |
| T15 | DoS / 资源耗尽（高周转沙箱、扫描、慢速攻击） | 海量沙箱同时启动、慢 TLS 握手、超大 header/body、缓存爆炸、日志洪泛、gRPC 慢消费者 | 全链路有界（设计 03 §8）：连接/流/并发/缓冲/缓存/队列/日志速率上限；过载显式 503/429；控制面编译 debounce + 单块 8 MiB / manifest 16 MiB / BlockStore 64 MiB 上限；gRPC 每 gateway 队列深度 1、慢消费者断开；`ArcSwap` 无锁切换 | 外部 DDoS 由 CNI/主机/网络层处理；Aegress 防护目标是进程内不 OOM、不雪崩 |
| T16 | DNS 外带与 DNS 重绑定 | 通过 DNS 查询外带数据；DNS 返回变化让 gateway 连到不同 IP | Cilium 允许 DNS 仅到集群 DNS，可选 DNS proxy/toFQDNs 限制可解析域名；gateway 连接 `orig_dst` 不重解析；`resolveHost` 校验使用有界 TTL 缓存且只做判定 | 集群 DNS 日志/解析策略需独立配置；DNS 隧道外带不由 Aegress 内容检查解决 |
| T17 | 控制面 gRPC 慢消费者/leader 过载 | 大量 gateway 重连、慢读取导致 leader 内存/CPU 压力 | 每流仅保留最新待发的缺失块集合 + manifest；writer 阻塞/超时即断流；消息上限 32 MiB；连接数上限；BlockStore ≤64 MiB；leader 容量目标与监控；未来按 gateway 分片 | 单 leader 推送容量需压测（设计 04 §11 待确认） |
| T18 | LLM 内容攻击/数据外带经允许 API | 用户数据经允许的 LLM API 外发、prompt injection 输出恶意指令、模型输出被沙箱执行 | **设计边界声明**：Aegress 不解析或审查 LLM 内容（不提供 prompt/response guardrail）；白名单限制的是**可访问的 host/path/method**，凭证注入防止沙箱持有真实凭证；内容治理由外部 guardrail / 沙箱 runtime 负责 | 明确写进文档避免误期望；审计只含元数据，无法回答“发了什么内容” |
| T19 | Classic sidecar 模式的初始化窗口 | K8s <1.29 回退 classic 模式时，用户 init container 在 redirector 启动前运行 | 该阶段 Cilium CNP 已生效（只允许 DNS + gateway，且 gateway 尚无可经路径），用户 init 无法外连；`aegress-init` 追加在用户 init 之后；文档限制 classic 仅作兼容回退 | 若 CNP 未部署，classic 模式在 init 阶段存在暴露窗口；因此 classic 模式必须与 CNP 同时启用（文档与 Helm NOTES 强提示） |
| T20 | 审计日志注入/伪造 | 恶意 host/path/method 含换行/控制字符，污染日志或注入伪造字段 | 结构化 JSON 编码转义；字段长度上限；不记录 query 值与 body；日志管道按不可信输入处理；指标不用用户输入做 label | 日志管道自身的完整性由运维 SIEM 保障 |
| T21 | 性能剖析端点被滥用或泄露内部信息 | `:15091`（gateway）/`:6060`（controller）暴露 pprof/heap/runtime 端点；攻击者据此消耗 CPU、获取函数名/内存结构/服务拓扑，或租户访问到调试数据 | 默认关闭；独立端口且仅集群内绑定 Pod IP；NetworkPolicy 仅允许 profiling/可观测命名空间；可选 Bearer token（调试 Secret 不挂载到沙箱）；CPU profile 单并发 + ≤60s；heap dump ≤64Mi 且用完即删；只提供采样 profile（函数名/栈/大小），禁止内存 dump/文件下载；所有剖析请求审计；生产配置可整体禁用 feature | 拥有集群调试网络权限的人员可获取模块结构与内部调用路径（属受信运维）；持续剖析标签需避免引入高基数/租户标识 |

## 3. Fail-closed 契约汇总

| 失败/状态 | 行为 | 负责组件 |
| --- | --- | --- |
| 应用容器 opt-in 但 Pod 为 hostNetwork/Windows，或控制器无法读取 CA 配置 | 准入拒绝（Pod 不创建） | Webhook |
| init 安装 iptables/CA bundle 任一步失败，或 native sidecar 模式下 redirector 未就绪超时 | init 非零退出，Pod 不启动 | aegress-init |
| 身份 token 缺失/过期/验签失败/audience 不匹配 | 关闭连接，不回落默认身份 | gateway |
| 无 `enforce` 策略选中身份 | 默认拒绝（`no_policy`） | PDP |
| 策略/凭证规则/Provider/Secret 无效或引用失效 | 资源 `Invalid` 且不参与编译；相关请求默认拒绝；不产生部分生效策略 | 控制面编译 + PDP |
| 规则无匹配 | 默认拒绝（`default_deny`） | PDP |
| deny 与 allow 同时命中 | 拒绝（deny 优先） | PDP |
| passthrough/明文 HTTP 目标绑定校验失败 | 拒绝（`destination_unverified`） | PDP |
| 所需凭证换取失败/超时/熔断/凭证规则不匹配但 `requireCredentials=true` | 返回 503/502/403，**不转发上游**，不降级为无凭证 | CDP |
| 启用发送方约束后 DPoP/mTLS 失败或未返回期望 token_type | 返回 502/503，不降级为 Bearer/无客户端证书 | CDP |
| 上游 TLS 校验失败 | 502 `upstream_tls_error`，不跳过校验 | gateway |
| gateway 未收到首个可应用 manifest，或当前 manifest 超过 `valid_until` | 拒绝新连接/新请求（503 `policy_stale`），`/readyz` 503；已有连接不再接受新请求 | gateway |
| 快照校验失败（digest/版本回退/schema） | NACK 并保持旧运行时；旧快照过期后同上进入 stale | gateway |
| sidecar 无法连接 gateway / gateway 不可用 | 关闭或拒绝连接，**不回退直连** | redirector |
| 控制面 leader 切换 / gRPC 断流 | `valid_until` 内继续服务；重连退避；超时后 stale fail-closed | gateway + controller |
| refresh token 刷新失败且 access token 已过期 | 从快照移除 token，相关请求 503；标记 `RefreshFailed`/`ReauthRequired`，停止自动重试 | 控制面 Refresh Manager |
| 目标为 loopback/link-local/metadata 等受保护地址 | 建连前拒绝（`destination_blocked`） | gateway |

**显式降级开关（默认关闭，开启需评审并告警）**：

- `EgressPolicy.spec.enforcement: audit`：只记录影子决策，不授权、不拦截、不换取凭证；
- `snapshot.staleSnapshotPolicy: allow`：快照过期后继续服务（不推荐；持续指标告警）；
- 凭证规则 `scheme: http` + `allowInsecure: true`：允许对明文 HTTP 注入凭证（仍受目标绑定校验）；
- `injection.sidecarMode: classic`：兼容旧集群，安全属性弱于 native sidecar（T19）；
- 明文 HTTP 的 host-based allow：必须满足目标绑定（§3.10），默认拒绝 `destination_unverified`。

## 4. 可靠性设计摘要与运维 runbook

### 4.1 关键可靠性属性

- **数据面无状态、可横向扩展**：gateway 不持有控制面连接状态以外的持久状态；重启后重新 Enroll（bootstrap token 有效时）并重新拉取快照；HTTP/2 多路复用与 TLS 会话复用降低握手压力。
- **高周转沙箱**：准入 + init + redirector 启动路径有界（无逐 Pod 控制面 RPC；policy 变更走快照广播）；叶证书缓存与 singleflight 防止指纹风暴；Pod 启动时间目标（待基准验证）：注入后 init + redirector 就绪 p99 ≤ 2s（不含调度与镜像拉取）。
- **控制面 leader 单写者**：编译/版本号/CA/Refresh 均由 leader 执行；leader 切换在 Lease 超时（≤15s）内完成；webhook 全副本服务避免单点。
- **快照分发**：内容寻址分块（block-level CAS）+ Manifest 提交 + zstd 压缩的增量推送；只发 gateway 缺失的脏块（策略按 namespace、凭证按 provider、SSO token 独立小块、TLS 按 gateway），未变化块跨版本/跨 gateway/跨 leader 重启复用；版本单调、`manifest_digest` 校验、租约续期；慢消费者断开重连；`valid_until` 提供明确故障窗口；controller `BlockStore`（≤64 MiB）与 gateway 块缓存/staging（≤32 MiB/16 MiB）均内存-only 有界。
- **故障隔离**：IdP 故障只影响需要该 provider 的 allow 请求；单个 provider 熔断不影响其他 provider 与纯 allow 流量；Node/DaemonSet 故障按节点隔离，Service 模式由多副本分摊。
- **资源上界**：设计 03 §8 的全部上限 + 控制面上限（快照 16 MiB、策略 20k、规则 200k、消息 32 MiB、每流队列深度 1、每 provider refresh worker 1、webhook body ≤ 3 MiB、informer 缓存按 CRD 数量自然受限）。
- **LLM 快速路径**：流式透传不随 body 增长内存；SSE 长连接不阻塞其他连接；不因内容审查/缓存引入额外故障面。
- **性能剖析预留**：分阶段耗时指标、`tokio-metrics`/Go `runtime/metrics`、trace span 名称与独立剖析端口在 v1 即占位；剖析默认关闭，开启后单并发限时采样、上传失败丢弃，不与请求路径共享阻塞资源（见设计 03 §10.4、设计 04 §10.3）。

### 4.2 运维 runbook（实现阶段交付文档）

| 场景 | 处置要点 |
| --- | --- |
| Control CA / Workload CA 轮换 | 双信任发布 → 重新签发 gateway/webhook 证书 → 等待应用 Pod 重建或滚动获得新 Workload CA bundle → 移除旧根；步骤需演练 |
| Gateway 证书过期 / bootstrap token 失效 | 检查 `AegressGateway` status 与 `aegress_controller_renew_total`；轮换 `aegress-gateway-bootstrap`（双 token 宽限）；重建 gateway Pod 触发 Enroll |
| 快照 stale / NACK | 查看 `aegress_controller_snapshot_nack_total{reason}` 与 controller events；修复无效 CRD 或 Secret；确认 leader 健康与 `aegress-snapshot-meta` 未被删除 |
| Leader 切换 | 监控 `aegress_controller_leader`；确认 gateway `snapshot_stream_connected` 恢复；切换窗口内 `valid_until` 是否足够（不足则调大 TTL 或缩短 Lease） |
| Refresh token `ReauthRequired` | 重新在 IdP 完成 SSO 预授权并将新 refresh token 写入 Secret；确认 `RefreshHealthy` 后请求恢复 |
| Cilium 策略误配导致沙箱无出网 | 检查托管 Pod 的 CNP 是否允许 DNS 与 gateway 15080；确认 gateway Pod 标签、mode（Service ClusterIP vs node hostPort）、Cilium hostPort/LRP 行为 |
| 紧急禁用某个上游/凭证 | 加一条更高层级的 host-level deny 规则或禁用相关 Provider（写 CRD，秒级经快照生效；不重建 Pod）；删除 `AegressGateway` 可吊销失陷 gateway |
| Classic sidecar 回退 | 确认目标 namespace 已启用 Cilium 基线 CNP（T19），再切 `injection.sidecarMode: classic` 并滚动重建 |

## 5. 安全与稳定性检查清单（实现/发布门禁）

**架构与代码**

- [ ] Rust 策略/凭证/代理 crate 使用 `#![forbid(unsafe_code)]`；redirector/init 的 syscall 封装最小化并逐条评审。
- [ ] 数据面不链接 Kubernetes client；无 in-process WASM / Lua / JS / CEL / 动态库加载 / 正则热路径 / 模板表达式。
- [ ] PDP 依赖闭包不含任何凭证值类型；CDP 不导入策略评估 crate；两者接口仅为 `Decision`/`CredentialRequirement` 与 `HeaderMutation`/`UpstreamTlsProfile`。
- [ ] 所有不可信输入（PROXY v2/TLV、ClientHello/SNI、JWT、HTTP 头、路径、MCP JSON、DPoP 响应头、DNS 答案）有长度上限、错误处理、无 `unwrap/expect`；对应 fuzz target 存在且 CI 定期运行。
- [ ] 凭证/密钥类型实现脱敏 `Debug` 与 `zeroize`；错误信息不回显请求头/body/token/nonce；日志、审计、指标代码评审并带金丝雀扫描测试。
- [ ] 默认拒绝、deny 优先、无策略拒绝、目标绑定（passthrough/明文 HTTP）有单元测试与 e2e 用例。
- [ ] 未启用 `sender-constraint` feature 时 schema 中非 `none` 配置被拒绝；启用时所有失败路径 fail-closed 且无降级分支。

**部署与集群**

- [ ] controller/gateway/redirector/init 镜像：非 root、只读根文件系统、`allowPrivilegeEscalation: false`、drop ALL、seccomp RuntimeDefault；gateway 不需要任何 capability；应用容器文档要求无 `NET_ADMIN`/`privileged`。
- [ ] 沙箱 namespace 基线 Cilium CNP 已存在并命中 `aegress.io/injected: "true"`；metadata deny 生效；未对托管 Pod 叠加 Cilium L7 规则。
- [ ] gateway 零 Kubernetes API 权限；bootstrap token Secret 仅挂载到 gateway Pod；controller Secret 读取范围（`--watch-namespaces`）已评审。
- [ ] RBAC 最小化并逐条评审（CRD、secrets、pods patch only self label、leases、webhook config）。
- [ ] NetworkPolicy/CNP 限制 controller 10443/10444/9090 与 gateway 15080/15090 的访问来源；无公网暴露。
- [ ] CA 私钥 Secret 启用 etcd 加密，生产建议 KMS/HSM；镜像 digest 固定 + SBOM/可选签名验证。

**验证**

- [ ] 单元测试 + property test（路径规范化、host 规范化、JWT 映射、策略匹配、MCP 解析、DPoP proof 结构）+ fuzz（PROXY v2/TLV、ClientHello、HTTP 头处理、JWT、MCP、path）。
- [ ] 本地集成：真实 rustls 上游 + 假 IdP（RFC 8693/7523/CC/refresh/DPoP/mTLS）+ 假控制面流（ACK/NACK/断流/stale）；gateway 崩溃重启不影响其他 gateway。
- [ ] kind + Cilium e2e（Service 与 node 两种模式、CNP 阻断、metadata deny、EgressGatewayPolicy、classic 回退）。
- [ ] 混沌测试：控制面 leader 切换、gRPC 断流/慢流、IdP 超时/5xx、快照 NACK、证书临界续签。
- [ ] 24h soak：持续 LLM/SSE + MCP + 凭证换取 + 策略/凭证/证书轮换 + 身份/host 扰动 + IdP 故障注入；RSS 增长 ≤ 5%、无 fd/任务泄漏、无 panic。
- [ ] 基准：小请求 RPS/延迟、MITM 握手（缓存命中/未命中）、LLM 大流内存、DPoP proof 开销；结果存档。
- [ ] 安全测试：金丝雀凭证不出现在日志/审计/指标/错误响应；`/readyz`/`/healthz` 不泄漏内部信息；未授权 mTLS 客户端被拒。
- [ ] 剖析端口默认关闭且仅集群内可达；开启后单并发/限时/大小上限生效；剖析请求有审计；CPU profile 可被 `go tool pprof` 或 Pyroscope 正确解析；剖析数据不含凭证值；开启 CPU 采样与持续推送的开销经基准测量并记录（目标 CPU 采样 <5%、持续推送 <2%）。
- [ ] 增量块推送：未变化块不重复发送（断言单次变更只发送脏块 + manifest）；每块解压后校验 SHA-256 digest 与声明大小；zstd 解压按 `uncompressed_size` 限额且并发有界；缺失块 NACK `missing_block` 触发同版本补发一次；重连 `known_block_digests` 跳过已持有块；块缓存/staging 达上限行为正确且不落盘；淘汰敏感块后 `zeroize`。

## 6. 路线图

### Phase 0：调研与设计 RFC（当前）

- 产出：调研文档（OpenShell / OpenKruise Agents / kagent / agentgateway / Envoy AI Gateway / Kuadrant-Istio / Cilium / CB4A·WAG / OAuth·OIDC·SPIFFE 标准）、设计 00–05、ADR 0001–0005、待确认问题清单。
- 退出条件：定位（Agent 沙箱/运行时特化、LLM 快速透传）、核心语义（deny 优先/默认拒绝、身份与凭证分离、可选发送方约束、gRPC watch 推送、Cilium 分工）确认；待确认项有结论或明确默认。

### Phase 1：v1alpha1 可用实现（MVP）

**交付物**：

1. **API 与部署**：`aegress.io/v1alpha1` CRD（EgressPolicy、CredentialProvider、CredentialSet、CredentialRuleSet、IdentityProvider、AegressGateway）、Helm Chart（controller、webhook、gateway DaemonSet/Deployment+Service、RBAC、Cilium CNP 模板与示例）、CRD 打印列与状态条件。
2. **Go 控制面**：controller-runtime 控制器与校验、内容寻址分块编译（按 namespace/provider/JWKS/gateway TLS 分块、脏块检测、确定性序列化、zstd 压缩）与 `BlockStore`、Manifest/块级增量 gRPC watch 推送（leader 专用 Service、ACK/NACK/缺块补发/心跳/LeaseRenewal/续签）、CA 管理与 Enroll/Renew、Refresh Lifecycle Manager 单写者、metrics/events、admission webhook 注入（native sidecar 默认 + classic 回退）。
3. **Rust 数据面**：gateway（TLS 服务端认证隧道、PROXY v2 + TLV 0xE0、JWT 本地验签、TLS 预检与 MITM/passthrough、HTTP/1.1 + HTTP/2、SSE/LLM 快速透传、PDP deny-overrides + MCP 匹配、CDP staticSecret / oauth2ClientCredentials / oauth2TokenExchange / jwtBearer / oauth2RefreshToken(消费快照) / workloadAuthorizationGrant(实验)、注入 overwrite/placeholder、目标绑定校验、动态叶证书缓存、有界缓存/队列/连接、块级快照客户端（块缓存/staging/zstd 解压/digest 校验/Manifest 原子应用）、admin/metrics/audit）；redirector sidecar；init helper。
4. **测试、可观测性与文档**：单元/property/fuzz、假 IdP/假上游集成、kind + Cilium e2e、混沌与 24h soak 脚本、基准；v1 即内建分阶段耗时指标、runtime/资源指标、慢请求日志、trace span 命名与可选剖析端点（gateway `:15091` CPU profile + jemalloc stats，controller `:6060` pprof/runtime，默认关闭）；接入指南（Python/Node/Go/curl/Java CA 配置、沙箱 runtime 接入示例）、运维 runbook、性能瓶颈分析 playbook、示例策略与凭证。

**退出条件（Definition of Done）**：

- 沙箱 Pod 注入后：白名单 allow 的 LLM/SSE、MCP、包镜像请求按凭证规则成功注入并流式转发；deny/未匹配/无策略全部拒绝；绕过尝试（直连、QUIC、IPv6、metadata）全部失败；
- Cilium Service 模式与 node 模式（或经实测确定的默认模式）在 kind+Cilium 至少一个目标版本上通过 e2e；
- 控制面 leader 切换、gRPC 断流、快照过期、IdP 故障、证书轮换场景行为符合 §3 fail-closed 契约；
- 24h soak 通过；fuzz 无 panic；金丝雀凭证扫描通过；基准数据归档；
- 安全清单全部勾选或有明确豁免记录。

### Phase 1.5：加固与可选能力

- **可选发送方约束**：`senderConstraint`（DPoP RFC 9449 / mTLS RFC 8705）作为原生 Cargo feature 实现并默认关闭；覆盖 oauth2ClientCredentials / oauth2TokenExchange / jwtBearer；DPoP nonce、ath、密钥轮换、缓存键隔离；mTLS 客户端证书 profile 与连接池隔离；文档与测试。
- **策略增强**：Cluster 级基线/集群共享 `CredentialRuleSet`（ClusterEgressPolicy / ClusterCredentialRuleSet）、按 header 匹配（如审计/租户标识）、`audit` 影子模式的真实换取开关（可选）。
- **OBO / 用户委托子集**：在显式配置下允许 inbound verified user token 作为 token exchange 的 subject/actor token；WAG 协议跟进草案演进。
- **协议与流量**：MCP `tools/list` 响应过滤（按 deny 工具）、WebSocket/HTTP Upgrade（MITM 下显式允许）、IPv6 透明代理（或保持阻断）、在线 TokenReview 吊销检查（带缓存）。
- **控制面扩展**：非 leader 转发/共享快照存储、按 gateway 分片、独立凭证控制器（更小 Secret RBAC）、bootstrap token 替换为 SA token + TokenReview、Webhook `reinvocationPolicy: IfNeeded` 评估。
- **运维与剖析**：`aegressctl` 完整子命令（policy explain / snapshot show --redacted / pods stale）、HPA/容量指南、Cilium 多版本验证矩阵；持续剖析推送（Pyroscope pprof ingest / Alloy 抓取）、jemalloc heap profile、`tokio-console`/`go tool trace` 调试构建与剖析 runbook 完善。

### Phase 2：企业级凭证经纪与扩展

- `aegress-broker`：交互式 SSO（Authorization Code + PKCE / Device Authorization RFC 8628）、按 `(user, provider)` 的加密凭证存储（KMS 信封加密 / 外部 Vault）、OAuth 回调/授权提示；解决“按用户委托”和 refresh token 单写者局限。
- 云 STS 内置 connector（AWS / GCP / Azure 的 web identity / federation 特化）。
- 大规模多集群/多租户：按 namespace/team 分片下发凭证（避免全量广播）、独立 CDP 服务部署、跨集群快照。
- 受控进程外扩展：独立 Deployment 的 gRPC 扩展（严格超时 + 熔断 + 显式 fail-open/closed），永不引入进程内 WASM。

## 7. 验证与验收计划

### 7.1 测试层级

| 层级 | 范围 | 工具/方式 |
| --- | --- | --- |
| 单元测试 | 策略匹配、规范化、JWT 验签/映射、MCP 解析、路径/方法/前缀、DPoP proof 构造、缓存 TTL/LRU、有界队列 | `cargo test` / `go test` |
| Property test | 路径规范化幂等/安全性、host 规范化、前缀段边界、MCP 工具 glob、策略合并与 deny-overrides 性质 | proptest / Go fuzz |
| Fuzz | PROXY v2/TLV、ClientHello/SNI 解析、HTTP 头、JWT 段解析、MCP JSON、DNS 响应解析 | cargo-fuzz / Go fuzz（CI 定期长跑） |
| 本地集成 | gateway + 假控制面流 + 假 IdP（8693/7523/CC/refresh/WAG/DPoP/mTLS）+ 真实 rustls 上游；ACK/NACK/断流/stale/401 刷新 | Rust 集成测试 + testcontainers/本地进程 |
| 集群 e2e | kind + Cilium：Service/node 两种模式、CNP 阻断与允许、metadata deny、EgressGatewayPolicy、注入/CA/证书轮换/策略热更新、classic 回退 | CI（kind） |
| 混沌 | leader kill/切换、网络分区断流、IdP 超时/5xx、慢消费者、快照 NACK、证书临界过期 | 脚本化故障注入 |
| 长稳 | 24h soak（流量 + 轮换 + 故障注入） | nightly/手动；RSS/fd/任务/panic 指标 |
| 性能基准 | 小请求吞吐/延迟、TLS 握手/叶证书签发、LLM 大流内存、SSE 转发延迟、DPoP 开销、控制面推送 1000 gateway | Criterion / Go bench / 压测脚本 |
| 安全测试 | 金丝雀凭证泄漏扫描、未授权 mTLS、路径穿越/走私/MCP batch 回归、镜像/配置扫描 | CI + 手动审计 |
| 剖析与瓶颈分析 | 剖析端点（gateway `:15091`、controller `:6060`）默认关闭与访问控制；CPU/heap profile 可解析为火焰图；分阶段耗时与 runtime 指标完整；Pyroscope 推送（可选）失败不影响数据面；剖析开销测量 | CI/集成 + 基准 + 手动验证 |
| 增量快照与推送体积 | 脏块检测（单资源变更只重发对应块）；确定性序列化 digest 复用；zstd 压缩/解压限额；缺块 NACK 补发；重连/leader 切换 `known_block_digests` 复用；块缓存/staging 有界与逐出；策略/凭证/证书轮换场景端到端验证 | 单元/property/fuzz + 假控制面集成 + kind e2e |

### 7.2 验收指标（初始目标，待实现后基准验证）

| 类别 | 验收目标 |
| --- | --- |
| 功能 | Phase 1 范围全部通过 e2e；deny 优先/默认拒绝/目标绑定/凭证绑定无绕过用例 |
| 安全 | 金丝雀凭证 0 泄漏；数据面无 K8s API 权限；未授权/吊销 gateway 证书 100% 拒绝；fail-closed 契约每条有测试 |
| 可用性 | 控制面 leader 切换窗口内已有 gateway 在 `valid_until` 内不中断；超时后按设计 503；恢复后自动重连并只补缺失块 + 最新 manifest 后恢复 |
| 稳定性 | 24h soak：RSS 增长 ≤ 5%，无 fd/任务泄漏，无 panic；fuzz 无 panic |
| 性能 | 单副本 ≥ 10k req/s（keep-alive、缓存命中）；代理自身 p99 开销 ≤ 2ms（同节点）；叶证书签发未命中 p99 ≤ 1ms；DPoP proof p99 ≤ 0.2ms；LLM 大 body 内存不随 body 增长；剖析开销（CPU 采样 <5%、持续推送 <2%）在基准中测量 |
| 兼容性 | K8s ≥1.29（native sidecar）+ classic 回退；amd64/arm64；Cilium 目标版本矩阵通过（版本基线待确认） |

> 当前 Phase 0 环境未安装 Docker/Kubectl/Helm，集群 e2e、soak 与基准尚无法执行；以上均为实现阶段的验收计划，不代表已验证结果。本地可在具备 Rust/Go 工具链后先落地单元、property、fuzz、进程内集成测试与 Criterion / `go test -bench` 基准（含 pprof 火焰图工件）。

## 8. 风险登记

| 风险 | 影响 | 缓解 | 阶段 |
| --- | --- | --- | --- |
| Cilium eBPF hostPort 与 CNP 策略可见性不符合预期 | node (DaemonSet) 模式策略失效或不可达 | Service 模式作为默认；kind+Cilium 实测；回退 LRP/hostNetwork+Host Firewall | Phase 1 |
| Leader 故障切换窗口超过 `valid_until` | 新请求 503、可用性下降 | 合理 TTL（5m）与 Lease（15s）；续租 2m；监控告警；容量压测 | Phase 1 |
| Refresh token 轮换的“刷新成功但回写失败”窗口 | 需人工重新 SSO 授权 | 条件 `ReauthRequired` + runbook；Secret 乐观锁；Phase 2 broker/KMS | Phase 1/2 |
| Gateway 或 Controller 被攻破的高价值风险 | 凭证/CA 泄漏，大范围影响 | 最小权限、内存-only、短 TTL、NetworkPolicy、可选发送方约束、CA KMS/HSM、审计；Phase 1.5 凭证分片 | 全阶段 |
| 快照全量广播凭证到所有 gateway | 单个 gateway 被攻破可读所有 provider 凭证 | v1 接受并文档标注；Phase 1.5/2 按策略/namespace 分片与独立 CDP | Phase 1.5/2 |
| passthrough/明文 HTTP 的 SNI/Host 伪造 | 白名单绕过与数据外带 | 设计 02 §3.10 强制目标绑定（`destCIDRs`/`resolveHost`）；e2e 验证 | Phase 1 |
| `resolveHost` 与 Pod DNS 视图不一致 | 合法请求被误拒（`destination_unverified`） | 文档要求统一集群 DNS；`audit` 先观察误报；提供 `destCIDRs` 备选 | Phase 1 |
| 无 in-process WASM/脚本导致新协议需要发版 | 扩展速度受控 | 明确取舍（ADR-0002）；原型验证后合入原生模块；稳态优先 | 常态 |
| Aegress 不检查 LLM 内容被误当安全防线 | 审计/合规期望偏差 | 文档、README、审计字段明确只记录元数据；告知需外置 guardrail | Phase 0/1 |
| 控制面单 leader 推送容量不足 | 大规模 gateway 重连风暴 | 指标/压测；Phase 1.5 分片或转发/共享存储 | Phase 1.5 |
| K8s <1.29 使用 classic 模式 | init 阶段依赖 CNP 护栏 | native 为默认；classic 强制 CNP 与文档警示；e2e 覆盖 | Phase 1 |
| 增量分块/压缩引入的复杂性与缓存内存 | 块缓存/staging 占用、解压 CPU、压缩炸弹、块拼装 bug | 严格上限（单块 8 MiB、manifest 16 MiB、缓存 32 MiB、BlockStore 64 MiB）、digest 校验、zstd 声明大小限额、并发受限、fuzz 畸形块/manifest、基准测量压缩开销、块只存内存 | Phase 1 |
| 大 namespace 单 POLICY 块过大 | 单块接近 8 MiB，策略变更推送体积偏大 | 监控 `snapshot_manifest_bytes`/块大小；Phase 1.5 支持按 namespace 内策略哈希/分片拆分；早期在编译期拒绝超限并给出 event | Phase 1/1.5 |

## 9. 待确认问题汇总

> 每项给出**建议默认**；请在评审时确认或调整。已确认项：场景定位为 **Agent 沙箱与运行时特化**；控制面 Go、数据面 Rust；支持 DaemonSet node 与 Deployment+Service 两种模式；控制面通过 mTLS gRPC watch 流式推送快照（数据面不直接 watch K8s API）；发送方约束作为可选能力；**LLM 请求不处理语义，按白名单流式快速透传**；Cilium 负责 L3/L4。

### 9.1 产品与策略语义

| # | 问题 | 建议默认 |
| --- | --- | --- |
| Q1 | 工作名 `Aegress` 与 Apache-2.0 许可证是否保留？正式仓库名/组织归属？ | 保留 `Aegress`（AI/Agent + Egress）与 Apache-2.0 |
| Q2 | 默认身份受众：projected token `audience` 用 `aegress` 还是直接配成下游 IdP 受众？ | 默认 `aegress`；允许 Helm 覆盖（IdP 信任集群 issuer 时可用同一受众换取） |
| Q3 | v1 是否支持 inbound 已验证用户 token 作为 token exchange 的 subject token（On-Behalf-Of）？ | v1 仅 workload identity；OBO 放 Phase 1.5（显式配置，默认关闭） |
| Q4 | SSO refresh token 存储：K8s Secret（单写者回写）还是必须接 Vault/KMS？ | v1 用带标签 Secret + leader 单写者；Phase 2 broker 支持 Vault/KMS 信封加密 |
| Q5 | `CredentialRuleSet` 作用域：同 namespace 引用是否足够？是否需 `ClusterCredentialRuleSet`/跨 namespace 共享？ | v1 同 namespace；Phase 1.5 提供 Cluster 级共享与 `ReferenceGrant` |
| Q6 | Token 交换失败/过期时是否允许短暂旧 token 宽限？ | 默认 `maxStale=0`（过期即拒绝），不做宽限 |
| Q7 | Host 通配：`*.example.com` 仅匹配一层 label，是否需要多层 `**.` 或前缀通配？ | 仅精确 + 单标签通配 + `*`；不支持多层/前缀通配（显式列出或规范命名） |
| Q8 | 是否需要 Cluster 级基线策略（`ClusterEgressPolicy`）与 namespace 级策略叠加？ | v1 仅 namespace 级资源 + GitOps 分发；Phase 1.5 引入 Cluster 基线 |
| Q9 | `pathPrefixes` 是否足够（段边界前缀），是否需要路径 glob/正则？ | 仅段边界前缀；不支持正则/glob（可预测、线性时间） |
| Q10 | 明文 HTTP 凭证注入：完全禁止还是显式 `allowInsecure: true`？ | 默认禁止；显式 `allowInsecure: true` + 目标绑定 + 审计 warning |
| Q11 | `audit` 策略是否应触发真实凭证换取以测量失败率/延迟？ | 否；只记录“将注入的 provider/set 名称”，不调用 IdP |
| Q12 | MCP batch 请求：直接 403 还是 Phase 2 逐项评估？ | v1 直接 403 `mcp_batch_unsupported`；Phase 2 再评估逐项 |
| Q13 | WebSocket/HTTP Upgrade：v1 MITM 下 501 + 提示 passthrough？ | 是；Phase 1.5 再考虑显式 Upgrade 支持 |
| Q14 | 是否需要 LLM 细粒度策略（按模型名/header/请求体字段）？ | 不需要；保持纯白名单（host/path/method + 凭证注入），LLM 请求快速透传 |
| Q15 | 目标绑定硬化（设计 02 §3.10）是否 v1 强制？`resolveHost` 的 DNS 一致性？ | v1 强制 `destCIDRs` 或 `resolveHost`；先支持 `audit` 观察误报再切 enforce |
| Q16 | Hostless 原始 TCP allow 是否必须显式 `destCIDRs`？ | 是（v1 编译要求 `ports` 非空且至少一个 `destCIDRs` 或显式 `allowAnyDestination: true` 标记） |

### 9.2 凭证、发送方约束与注册

| # | 问题 | 建议默认 |
| --- | --- | --- |
| Q17 | 发送方约束实现阶段与优先级：DPoP vs mTLS？ | v1 预留 schema，Phase 1.5 作为原生 feature 实现；DPoP 先于 mTLS；启用即 fail-closed |
| Q18 | mTLS 客户端证书是否需要自动 CSR 申领（企业 PKI）？`staticSecret` 是否允许纯传输 mTLS？ | v1.5 只支持 Secret 预置证书；自动申领放 Phase 2；`staticSecret` 的纯传输 mTLS 走独立上游 TLS profile（非 senderConstraint） |
| Q19 | `oauth2RefreshToken` 叠加 DPoP/mTLS 的 CDP 单写者租约是否值得做？ | Phase 2 与 broker 一起评估；v1 明确不兼容 |
| Q20 | Gateway 注册认证：bootstrap token Secret 还是 projected SA token + TokenReview？ | v1 用 bootstrap token（简单、无 API Server 依赖）；Phase 1.5 评估 SA token + TokenReview |
| Q21 | 注册表 `AegressGateway` 用 CRD 还是 ConfigMap/Lease？ | CRD（typed status、可被 `aegressctl`/运维直接观察） |

### 9.3 控制面、部署与 Cilium

| # | 问题 | 建议默认 |
| --- | --- | --- |
| Q22 | 快照 gRPC 服务高可用：leader 专用 Service（patch 自身 label）还是非 leader 转发/共享存储？端口 `10443`/`10444` 分离？ | v1 leader 专用 Service + 端口分离；Phase 1.5 评估转发/分片 |
| Q23 | Secret 读取范围：默认集群范围还是强制 `--watch-namespaces`？是否拆分凭证控制器？ | 默认集群范围（带标签过滤与 `--watch-namespaces` 选项）；Phase 1.5 评估独立凭证控制器 |
| Q24 | 是否全量广播 `credential_bundle` 到所有 gateway？ | v1 是（简化）；Phase 1.5/2 按 namespace/策略分片或独立 CDP |
| Q25 | Helm 默认网关模式：`service` 还是 `node`？ | 默认 `service`；`node` 在 kind+Cilium hostPort 实测通过后作为低延迟选项 |
| Q26 | Cilium 最低版本与 CNP 管理方式：Helm 渲染模板还是控制器自动管理（`cilium.managePolicies`）？ | 版本基线以 e2e 确定（建议 ≥1.15 验证）；v1 提供 Helm 模板，自动管理作为可选 |
| Q27 | K8s 基线：native sidecar 要求 ≥1.29，classic 仅作回退是否可接受？ | 接受；classic 需 CNP 强制启用并在文档标注 |
| Q28 | Webhook `reinvocationPolicy`：`Never` 还是 `IfNeeded`？ | `Never`（幂等由注入标记保证）；如集群有其他 mutating webhook 冲突再改 `IfNeeded` |
| Q29 | 控制面容量目标：单 leader 支持 1000 gateway、16 MiB manifest（块级增量）、2 分钟续租是否满足首期？ | 作为首期压测目标；超出时 Phase 1.5 分片 |

### 9.4 验证与发布

| # | 问题 | 建议默认 |
| --- | --- | --- |
| Q30 | 首期支持的 Cilium / Kubernetes / 节点架构组合？ | K8s 1.29+（amd64/arm64），Cilium 目标版本在 CI kind 中验证 |
| Q31 | 是否要求 v1 通过 24h soak 与 fuzz 长跑后才发首个 release？ | 是；至少一个 24h soak 记录 + fuzz 无 panic 证据进入 release notes |
| Q32 | 发布物形态：仅 Helm + 镜像，还是同时提供 `aegressctl` 二进制与 CRD 安装 bundle？ | Helm Chart + 多架构镜像 + `aegressctl`（Linux/macOS/Windows 静态构建） |
| Q33 | 性能剖析栈：仅语言原生 pprof / Pyroscope，还是同时要求接入集群级 Alloy/eBPF 持续剖析？默认是否开启持续推送？ | v1 默认关闭，提供 pprof 端点和分阶段指标；Phase 1.5 提供 Pyroscope 兼容推送（可选开启），兼容 Alloy 抓取；不内置 eBPF agent |
| Q34 | 二进制符号策略：发布镜像保留符号（体积更大）还是单独发布 debuginfo/符号包用于线上火焰图？ | 发布剥离符号镜像 + 独立 debuginfo 工件（含 frame pointer 构建），按需拉取用于符号化 |
| Q35 | 增量快照的块粒度与默认值是否接受？是否需要把大 namespace 的 `POLICY` 块再按策略分片？zstd 默认开启是否可接受？ | 默认按 namespace/provider/JWKS/gateway TLS 分块；zstd level 3 默认开启；大 namespace 分片放 Phase 1.5；块只存内存；具体默认值见设计 04 §11 |
