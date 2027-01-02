# 参考原型专题：带出口网关设计的 Agent 沙箱与凭证代理项目

> 专题建立：2027-01-02。调研范围：GitHub 收藏列表 [pandazhangS/sandbox](https://github.com/stars/pandazhangS/lists/sandbox) 中带出口网关 / 凭证代理设计的开源项目，并补入前序已调研的 [nono](https://github.com/nolabs-ai/nono)。
>
> 编写约定：每篇专题固定以某个 commit 为快照（正文与索引中的链接均可核对），事实描述只取自该快照的源码、文档、OSEP 或 proposal；设计推论统一标注「**对 Aegress 的启示**」，并指向 Aegress 设计文档的具体章节。系列定位是“可复用的实现原型与工程细节”，Phase 0 的基线调研与横向取舍见 [调研：参考项目与标准](../01-landscape.md)。
>
> **Aegress 对照口径**：专题撰写期间仓库新增 [调研 02：方案评估与最小原型验证](../02-prototype-evaluation.md)（2026-12-29），v1 方向收窄为 **80/443 透明纳管 + 节点 DaemonSet 网关**（443 读取 SNI 现签叶证书终止 TLS、80 按 Host；默认不注入边车，仅在必须强制拦截全量出站 L7 时注入轻量单一职责边车）；早期设计 00-05 中的 redirector + PROXY v2/TLV 隧道不再作为 v1 路径；数据面底座评估 agentgateway（Rust）为首选、Envoy 对照；透明模式下身份优先评估 Cilium identity / SPIFFE mTLS，过渡期使用 Pod IP→ServiceAccount 短期映射。各专题 §10 的“Aegress（本方案）”列与启示已按此更新；设计 01-05 继续作为策略、凭证、安全语义与待确认问题（Q1-Q35）的基线。

## 0. 收录范围与筛选

收藏列表共 28 个仓库。按“是否在沙箱出口路径上设计了拦截、策略或凭证处理”初筛，最终拆为 7 篇专题：

| 专题 | 项目与快照 | 形态 | 出口设计定位 |
| --- | --- | --- | --- |
| [nono](nono.md) | [nolabs-ai/nono](https://github.com/nolabs-ai/nono) `d51bd46`（Apache-2.0，Rust） | 单机 / 单 Pod Agent 运行时安全工具 | supervisor 内 L7 代理 + Landlock/seccomp/Seatbelt；选择性 MITM；phantom、OAuth 登录捕获、AWS SigV4、四态端点策略、审批与限流 |
| [OpenSandbox](opensandbox.md) | [opensandbox-group/OpenSandbox](https://github.com/opensandbox-group/OpenSandbox) `a666d8e`（Apache-2.0，Go + Python mitmproxy + nftables） | 沙箱平台内置 egress 组件 | `dns` / `dns+nft` / `forward` 三模式；Credential Vault（OSEP-0012）；凭证绑定 TLS（OSEP-0023）；Exchange 凭证（OSEP-0025）；Fast Sandbox 共享 egress |
| [CubeSandbox](cubesandbox.md) | [TencentCloud/CubeSandbox](https://github.com/TencentCloud/CubeSandbox) `b0cb80e`（Apache-2.0，eBPF + OpenResty/Lua） | 微虚机沙箱平台网络数据面 | CubeVS eBPF LPM 表与每包全局 deny；CubeEgress TPROXY + SNI 现签证书；first-match L7 规则；仅静态 header 注入 |
| [agent-vault](agent-vault.md) | [Infisical/agent-vault](https://github.com/Infisical/agent-vault) `d88065e`（MIT 除 `ee/`，Go） | 通用 Agent 凭证代理 + Vault | forward MITM 仅 HTTP/1.1；按 vault 的服务匹配与占位替换；OAuth 自动刷新与动态 secrets；人审 Proposals；容器隔离运行 |
| [strands-agents/box](strands-box.md) | [strands-agents/box](https://github.com/strands-agents/box) `5c5a238`（Apache-2.0，Rust） | 单 box 安全运行时 | 每 box 进程内 egress gateway + Dogwood（Cedar 超集 + temporal）+ vault；双形式路径规范化；phantom；AWS SigV4；MCP；响应脱敏 |
| [smolvm](smolvm.md) | [smol-machines/smolvm](https://github.com/smol-machines/smolvm) `80d8b85`（Apache-2.0，Rust） | microVM 平台 | virtio-net mediated egress（`SMOLMEG2`）与外部 interceptor（`SMOLICPT`）；有序 L4 `egressRules`；带 NameConstraints 的凭证替换与响应 scrub |
| [OpenKruise Agents](openkruise-agents.md) | [openkruise/agents](https://github.com/openkruise/agents) `bb9c22e`（Apache-2.0，Go + Envoy） | K8s Agent Sandbox 平台 | v0.6 的 traffic-proxy（in-pod L4）+ traffic-control-plane + Envoy EPE；2026 系列 proposal：TLS 动作、tcpRules、proxy API、OAuth2 tokenTransformation、HTTP Callout、Agent 身份与委托凭证、SPIFFE Token Exchange、TrafficAccessToken |

**看过但未单列**（在收藏列表中出现，出口设计不足以独立成篇，或不属于出口网关范围）：arcbox（跟随宿主代理）、microsandbox（仅 secrets 特性）、tensorlake（仅 `--network-allow`）、tidelet（LLM 调度代理）、boxfork（网络白名单在 roadmap）、rivet Guard（内部路由）、kubernetes-sigs/agent-sandbox（生命周期 / ingress），以及纯运行时、VM、VFS 类项目。此筛选基于 2027-01-02 的仓库描述与 README 初筛，未做逐仓深读。

**与其他文档的分工**：OpenKruise Agents v0.6 的基线语义、kagent + Agent Substrate、OpenShell、agentgateway、Istio/Kuadrant、Cilium 已在 [01-landscape.md](../01-landscape.md) 覆盖；本系列不重复基线介绍，而是按项目吸收数据面细节、策略与凭证实现、失败关闭与运维边界。OpenKruise Agents 专题聚焦 v0.6 之后（2026 年）的 proposal 与 `pkg/proxy` 实现。

## 1. 能力维度横向对比

### 1.1 接入、拦截与策略

| 维度 | nono | OpenSandbox | CubeSandbox | agent-vault | box | smolvm | OpenKruise Agents |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 流量接入 | 显式 `HTTP(S)_PROXY`、反向代理 `/<service>`、独立 `nono proxy` | sidecar + mitmproxy（Docker 共享 netns，K8s 独占 NET_ADMIN）；Fast Sandbox 每 Fastlet Pod 汇总 egress，按源 IP 分 subject | CubeVS eBPF 打 `skb->mark` + host TPROXY（8080/8443） | 显式 forward proxy `:14322`（同一 listener 处理 CONNECT 与绝对形式 HTTP） | 每 box 进程内代理，受控进程 `HTTP(S)_PROXY=http://box:<token>@127.0.0.1:<port>` | virtio-net 网关 + 外部 loopback decider（`SMOLMEG2`）；或 `--egress-interceptor`（`SMOLICPT`） | in-pod `traffic-proxy`（L4）+ 中央 Envoy egress gateway（ext_proc EPE） |
| 绕过兜底 | Landlock + seccomp notify / Seatbelt `ProxyOnly`；无法强制则拒绝运行域名/凭证代理（WSL2 默认 error） | nftables 默认拒绝；DNS 阻断 DoT/DoH；forward 模式 init deny fence 拒绝非 DNS UDP/ICMP/IPv6/link-local | eBPF 每包先判 `global_deny_out`；`allow_internet_access=false` 装 `0.0.0.0/0` deny | host 模式为协作式；`vault run --isolation=container` 每次独立 bridge + OUTPUT DROP | 内核限制受控进程只能访问 gateway 与 telemetry 两个本地端口；`contain_egress=false` 可关 | virtio-net 逐流决定；UDP/ICMP 默认拒绝（除非显式 `--allow-udp`）；受保护地址底线优先 | L4 deny 先于并不可被 L7 覆盖；root/NET_ADMIN 容器仍可绕过，需 NetworkPolicy/主机防火墙配合 |
| TLS 拦截 | 选择性 MITM：托管凭证、phantom 消费、非 allow-all 端点策略或升级才 intercept，其余不透明隧道 | 仅当 SNI 命中活动 binding 时解密（Credential-bound TLS）；CA 异常仅锁 MITM addon 并 `/healthz` 503 | 透明 TPROXY 8080/8443，按 SNI 现签叶证书；根 CA 烘进模板并配 `NODE_EXTRA_CA_CERTS` 等 | 每个 CONNECT 都 MITM，仅 HTTP/1.1（ALPN 固定），内层 Host 改不了隧道，按 SNI 现签叶证书 | 每个 CONNECT 都拦截；内层请求 host 必须等于 CONNECT authority；每次运行内存 CA + 6 个 CA 环境变量 | 仅绑定 host 在 443 终止 TLS；机器 CA 带 critical NameConstraints；非绑定 host 字节透传并校验真实证书 | SecurityProfile `tls.action: Deny\|Passthrough`；Passthrough 端到端加密；Proxy 仅 HTTP/HTTPS 显式端口、无 userinfo、不发 `Proxy-Authorization` |
| 策略语义 | host 过滤 → `deny → approve → allow → default`；path 分段 glob；AWS operations | `reachable.ports.cap → deny.always → allow.always → user networkPolicy → defaultAction` | L3 `allow_out` 先于 `deny_out`，`global_deny_out` 先行且可撤销已建会话；L7 first-match-wins；路径仅末尾 `*` 前缀 | host 精确 > `*.` 单标签通配，端口具体，最长字面路径前缀，声明顺序；无 method/header 匹配；未匹配默认 passthrough（可按 vault `unmatched_host_policy=deny`） | Dogwood（Cedar 超集 + temporal）：动作 `net:connect`、`http:request`、`websocket:connect`、`mcp:call`；permit 需显式，forbid 覆盖 permit | 有序 L4 `egressRules`（transport/cidr/ports/action allow\|deny\|redirect），first-match；无匹配回落 CIDR 与 DNS hostname 策略；`--enforce-sni` | SecurityProfile 按 selector + priority；动作有序（block → mcpToolPolicy → headerManipulation → httpCallout → tokenTransformation → proxy → bypass）；`tcpRules` 有序 Allow\|Deny |
| 默认动作 | 域名默认拒绝；端点策略默认 `deny` | `defaultAction` 可配，规则优先级固定 | **默认放行**（`allow_internet_access=true`） | 未匹配 **默认 passthrough** | 空或缺失策略拒绝一切；`log_only` 模式仍保留强制拒绝 | 只有显式 allow 才直拨；无匹配时 TCP 进入 decider，UDP/ICMP 默认拒绝 | 无 profile 时默认 allow；选中 `TrafficPolicy` 后未匹配 allow 拒绝 |
| 凭证模型 | phantom 替换（4 种注入位）；OAuth2 CC、SPIFFE JWT-SVID、AWS SigV4、OAuth 登录捕获 | Credential Vault（只写）；占位替换 path/query/header/body；auth bearer/basic/apiKey/customHeaders/passthrough；Exchange resolver 换取 | 仅静态 header + 内联 secret，`${SECRET}` 模板，仅 `action.allow=true` 生效；无占位替换与动态经纪 | auth bearer/basic/api-key/custom（`{{ SECRET }}`）/passthrough；substitutions 覆盖 path/query/header/body/websocket；OAuth access+refresh 自动刷新；Infisical 动态 secrets | phantom（`strands_box_<64hex>`）或 `always`；placement header/basic_auth/query_param；AWS SigV4；一路由多 credential 组合 | 占位符只允许 header 或显式 `:body` 的 form 字段替换；`set_header` 覆写整头；响应 scrub raw/JSON/percent/Base64 | `tokenTransformation`（ApiKey；OAuth2 proposal 返回 `access_token: unused` 占位）、`identityInjection`、`headerManipulation`、`proxy`（proposal） |
| 身份来源 | 256-bit 会话 token + OS 沙箱；无 workload identity | 沙箱 / namespace / tenant（forward 模式由网关只信任已认证 tunnel 的身份头）；Fast Sandbox 按源 IP 分 subject | 按源 IP；共享 IP 上非 L7 请求回退 sticky L3 verdict，**L7 不是未命名身份的出口边界** | vault + actor token（Basic `token[:vault]`）；实例角色 + vault 角色，proxy 角色不可读秘密 | 每次 `box run` 随机 64 hex token，只区分 box 内外，box 内进程共享（box 即凭证边界） | host 侧 `machine_id` / `parent_id`，token/ID 永不进 guest | Sandbox/team 身份 + TrafficAccessToken JWT 离线验签；AgentIdentity + 用户委托 Principal Token；SPIFFE JWT-SVID + RFC 8693 |
| 审批与限流 | 四态 `approve` + terminal/webhook/chain；会话级作用域；每路由 token bucket 有界延迟 → 429 | 未在本次调研范围覆盖 | 未覆盖 | Proposals：agent 提议、人审（浏览器/CLI）、pending→applied/rejected/expired(7d)、事务合并；分层限流 AUTH/AUTHED/PROXY/GLOBAL，429 + Retry-After | 未覆盖 | 未覆盖 | Agent identity 与用户委托凭证 proposal；`rateLimit` 动作在基础规则模型 proposal 中定义 |
| 审计与指标 | 内存审计缓冲（4096）→ `audit-events.ndjson`，哈希链/Merkle + 可选 DSSE；无 `/metrics` | OTLP 指标（有界基数、不含域名/IP）；内核丢包 NFLOG 采样；scan quarantine | JSONL `access.jsonl`（http_request/security_event/tls_handshake）+ Prometheus `/metrics`；redactor 覆盖 header/Authorization/cookie/JSON body/inject secret | 请求日志入 DB（不含值）；固定错误面与 `X-Agent-Vault-Proxy-Error` | 流式有界缓冲审计；响应头/体 secret 替换 `[REDACTED]`；强制无压缩无 Range | 审计文件 8MiB 轮转 + 有界 events API；每机等待决策连接上限 256 | proposal 与 `pkg/proxy` 详见专题 |
| 部署形态 | 单机或普通 Pod（restricted PSS），无 Helm | 沙箱平台组件（Docker / K8s / Fast Sandbox） | Cubelet / CubeEgress 组件（root + CAP_SYS_ADMIN + seccomp） | 单二进制控制面 API + 代理，SQLite 默认 / Postgres HA，建议与 agent 分机部署 | 每 box 进程内置 | microVM host（Linux KVM / Apple Silicon） | K8s CRD + Envoy + in-pod traffic-proxy |

### 1.2 对 Aegress 的共性启示

1. **L4 兜底必须独立于 L7 决策**：CubeSandbox 的 `global_deny_out`、OpenKruise Agents 的 in-pod L4 deny、box 的内核端口限制、smolvm 的受保护地址底线都表明：出口网关的安全性依赖“沙箱只能到达网关”这一外层强制。Aegress 的 Cilium CNP + Pod init iptables 80/443 纳管（调研 02、设计 05 §3/§5）与之一致。
2. **默认放行是现实部署中最常见的风险面**：CubeSandbox 默认允许互联网访问、agent-vault 未匹配服务默认 passthrough、smolvm 无匹配时回落 CIDR/DNS 策略。Aegress 保持 deny 优先、default-deny 与 `audit` 影子模式，不引入“未匹配即透传”的默认值（设计 02 §3.2）。
3. **路径归一化与歧义必须显式拒绝**：nono 的 `ambiguous_path`、box 的“第二形式”与多解路径 403、OpenSandbox 的路径穿越/歧义 fail-closed 403 是同一条工程结论的不同实现；Aegress 设计 02 §3.5 应补齐对应测试向量。
4. **凭证不落负载需要覆盖响应方向**：box 的流式 `[REDACTED]` 替换与尾部保留、smolvm 的 raw/JSON/percent/Base64 scrub、OpenSandbox 的响应头脱敏、agent-vault 的“不返回值、日志不含值”。Aegress 的审计/响应路径需要相同级别的脱敏约束（设计 03 §10.2、设计 05 §3）。
5. **身份模型决定策略上限**：CubeSandbox 明确“共享 IP + guest 可自设 SNI/Host 时 L7 不构成身份边界”；OpenSandbox forward 模式要求网关只信任已认证 tunnel 注入的身份头；OpenKruise Agents 的 2026 proposal 才补齐 AgentIdentity、委托凭证与 JWT 离线验签。Aegress 的域内身份 JWT + 本地 JWKS 验签（设计 01 §1）仍是基线；调研 02 在透明模式下优先评估 Cilium identity / SPIFFE mTLS，过渡期 Pod IP→SA 映射必须尽快替换。
6. **审批、提案、限流是 Phase 1.5 / Phase 2 的成熟原型**：agent-vault 的 Proposals、nono 的 `approve` + 每路由限流可直接作为 Aegress 后续能力的语义参考，但都需要从单会话/单实例模型提升到集群多租户（设计 05 §6、§9）。

## 2. 各专题入口与主要落点

| 专题 | 最值得先吸收的内容 | Aegress 主要对照章节 |
| --- | --- | --- |
| [nono](nono.md) | 歧义路径拒绝、DNS 预检与固定、上游 h2 探测、WebSocket 白名单、显式代理入口与 `connection-info`、审批/限流模型 | 设计 02 §3.5/§3.10/§4；设计 03 §3.3/§4/§5/§8/§10.2；设计 05 §3/Q6/Q13 |
| [OpenSandbox](opensandbox.md) | 固定优先级的策略求值、DNS 拒绝与 DoT/DoH 阻断、Credential Vault 绑定与恶意路径 fail-closed、凭证绑定 TLS 与连接预算、Exchange resolver、forward 隧道模式、OTLP 有界基数 | 设计 01 §2（凭证类型、缓存、注入）；设计 02 §3.5/§3.7/§3.10/§4；设计 03 §3.3/§8/§10；设计 05 §3 |
| [CubeSandbox](cubesandbox.md) | eBPF LPM 表与全局 deny 的会话撤销、DNS 学习型放行、TPROXY 透明代理与 SNI 现签、L7 回退 sticky L3、注入闸门与审计 redactor | 设计 02 §3.2/§3.7/§3.10；设计 03 §3.3/§10；设计 05 §3/§5 |
| [agent-vault](agent-vault.md) | 按 vault 的服务匹配与优先级、占位替换语法与内容类型处理、ACE/KEK-DEK 静态加密与角色、OAuth 刷新单飞、动态 secrets lease、Proposals 审批流、容器隔离运行 | 设计 01 §2.4/§2.5/§2.6/§2.7；设计 02 §3.5/§4；设计 05 §6/§9 |
| [strands-agents/box](strands-box.md) | `net:connect` 两阶段判定与 DNS pin、phantom 先于策略、双形式路径与多解路径 403、响应脱敏与压缩/Range 拒绝、AWS SigV4 重签、MCP 与 backend 重路由 | 设计 01 §2.5/§2.8；设计 02 §3.5/§3.6/§3.10/§4；设计 03 §4/§8/§10.2；设计 05 §3 |
| [smolvm](smolvm.md) | 外部 decider 协议与首包采样、有序 L4 规则与受保护地址底线、CA NameConstraints 绑定 host、响应 scrub 编码、外部 interceptor 与 `SMOLICPT`、失败关闭与连接上限 | 设计 02 §3.7/§3.10；设计 03 §3.3/§3.5/§8；设计 05 §3 |
| [OpenKruise Agents](openkruise-agents.md) | TLS Deny/Passthrough 与 Proxy 隧道、`tcpRules` 与 HTTP 动作顺序、OAuth2 tokenTransformation、HTTP Callout、AgentIdentity 与委托凭证、SPIFFE/RFC 8693、TrafficAccessToken JWT 离线验证、虚拟接口重路由 | 设计 01 §1/§2.3/§2.6/§2.8；设计 02 §3.4/§3.7/§3.9/§4；设计 04；设计 05 §6 |

**建议阅读顺序**：先读 [nono](nono.md) 建立数据面安全细节的基线，再按兴趣选择平台型项目（[OpenSandbox](opensandbox.md)、[CubeSandbox](cubesandbox.md)、[OpenKruise Agents](openkruise-agents.md)）或凭证代理型项目（[agent-vault](agent-vault.md)、[strands-agents/box](strands-box.md)、[smolvm](smolvm.md)）。

## 3. 专题模板（新增项目时沿用）

每篇专题固定采用以下结构，保证跨项目可对照、可核对：

0. 结论摘要
1. 定位与总体架构
2. 绕过防治与信任边界
3. 数据面：代理模式、拦截与 TLS
4. 策略模型（匹配字段、优先级、默认动作、更新方式）
5. 身份与凭证（身份来源、凭证解析、注入、刷新、脱敏）
6. 审计与可观测
7. 部署、接入与管理面
8. 设计取舍与局限
9. 对 Aegress 的启示（9.1 建议直接吸收；9.2 Phase 1.5/2 候选；9.3 不宜照搬）
10. 与 Aegress 设计对照
11. 源码与文档索引（pinned commit）
12. 参考链接
