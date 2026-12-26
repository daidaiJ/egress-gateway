# 设计 00：总体架构与请求全链路

> 状态：Draft for review（Phase 0）。相关文档：[调研](../research/01-landscape.md)、[身份与凭证](01-identity-and-credentials.md)、[L7 策略](02-policy-model.md)、[Rust 数据面](03-data-plane.md)、[Go 控制面与 Cilium](04-control-plane-and-cilium.md)、[安全/可靠性/路线图](05-security-reliability-roadmap.md)。

## 1. 目标与非目标

### 1.0 场景定位：Agent 沙箱与运行时特化

Aegress 面向 **Agent 沙箱与运行时** 这一特定出站场景：Agent runtime / 沙箱编排器（例如 OpenKruise Agents Sandbox、kagent Agent Substrate、OpenShell 风格 supervisor runtime，或自研的代码解释器、工具执行、浏览器自动化 runtime）会为每次任务创建短生命周期、运行不可信代码的 Pod。这类沙箱的出站路径具有与普通微服务不同的约束，Aegress 围绕这些约束做专门设计：

| 沙箱/运行时场景约束 | 设计对应 |
| --- | --- |
| 沙箱内代码不可信（prompt injection、工具输出注入、任意代码执行） | 真实凭证不进入沙箱容器；沙箱只携带受众绑定的短期域内身份；凭证由 gateway CDP 换取并注入 |
| 沙箱频繁创建/销毁、生命周期短 | 准入注入完成一次性配置；gateway 本地签发并缓存叶证书；策略与凭证配置由版本化快照流式推送，无逐 Pod / 逐请求控制面调用 |
| 每个沙箱/Agent 需要独立身份、独立白名单、独立凭证策略 | 默认使用 projected ServiceAccount token 作为身份；按 namespace + ServiceAccount 选择 `EgressPolicy`；身份 token 卷只挂载给 redirector |
| 运行时形态多样，接入需要零改造 | 通过标准 Pod label/annotation `aegress.io/inject: "true"` 与命名空间/ServiceAccount 约定接入，不绑定某个 sandbox runtime 实现 |
| 出站目标以 LLM API、MCP Server、包镜像、企业 API 为主 | 精确域名 + 子路由前缀 + method 的凭证绑定；MCP/JSON-RPC 工具级黑白名单；**LLM 请求设定为白名单目标并走流式快速透传**（不解析、不缓冲、不改写请求/响应体） |
| LLM 响应为长连接 / SSE 流式输出 | 请求/响应体全程流式转发并逐块 flush；不整包缓冲、不做内容审查/响应缓存；仅当策略存在 MCP 条件时对小体积 JSON-RPC 请求体做有界读取 |
| 沙箱可能尝试绕过代理（QUIC、IPv6、直连外网、DNS 绕过） | init 阻断未标记 QUIC/IPv6；Cilium CNP 在 L4 只允许 DNS + gateway；gateway 拒绝 loopback/link-local/metadata 目标 |
| 沙箱 runtime 本身不可信或可能逃逸 | 失败一律 fail-closed（init 失败 Pod 不启动、gateway 不可达不回退直连、快照过期拒绝新请求）；Cilium 作为外层 L4 护栏 |

### 1.1 目标

Aegress 是运行在 Kubernetes 上的 **面向 Agent 沙箱与运行时的 L7 出口网关**，服务于 AI Agent、代码解释器、浏览器自动化、MCP 工具调用等“运行不可信代码”的负载：

1. **零改造透明接入**：带 `aegress.io/inject: "true"` label 或 annotation 的 Pod 由 Mutating Admission Webhook 自动注入 init container 与 sidecar redirector；应用代码无需修改（如使用常见 TLS 信任环境变量/系统信任配置）。
2. **身份驱动的策略与凭证**：负载仅携带短期域内身份 JWT（默认 Kubernetes projected SA token；兼容 SPIFFE JWT-SVID / 企业 OIDC）；gateway 本地验签，按验证后的身份（namespace / serviceAccount / SPIFFE ID）选择策略。
3. **凭证经纪而非 Secret 转发**：用域内身份向企业 IdP/STS 换取预先注册或动态申领的短期凭证（OAuth2 Client Credentials、RFC 8693 Token Exchange、RFC 7523 JWT Bearer、SSO refresh token、实验性 WAG），在 gateway 内缓存、刷新、按**精确域名 + 子路由前缀 + method** 绑定并注入请求头；凭证从不进入负载容器。
4. **L7 黑白名单**：allow（白名单）/ deny（黑名单）规则，deny 优先，默认拒绝，支持 `audit` 影子模式；TLS MITM 与 SNI passthrough 共存；支持 MCP/JSON-RPC 工具级匹配。
5. **两种数据面部署形态**：同一 Rust gateway 二进制支持 **DaemonSet（node-local，hostPort）** 与 **Deployment + Service（ClusterIP）**，sidecar 可按 Pod 注解或集群默认选择。
6. **与 Cilium 协同**：Cilium 负责 L3/L4/DNS/元数据阻断/稳定出口 IP；Aegress 负责 L7 与凭证。二者职责不重叠、不冲突，且 L4 deny 不可被 L7 allow 覆盖。
7. **长期稳定运行**：数据面纯原生 Rust；**不引入 WASM、Lua、JS、CEL 等进程内动态插件/表达式**；所有缓存、队列、缓冲、并发有明确上限与退化策略。

### 1.2 非目标（v1）

- 不替代 Cilium/云防火墙做 L3/L4 过滤、Egress IP 或 DNS 代理；不代理 UDP（QUIC 被阻断，回落到 TCP/TLS）。
- **不处理 LLM 请求语义**：不做 prompt/response 解析、模型路由、负载均衡、Token 计费、内容审查或响应改写。LLM API 在设计中就是白名单目标（域名 + 可选路径前缀/method + 可选凭证注入），命中 allow 后走流式快速透传路径。
- 不执行用户上传的任何代码/插件；不做进程内 WASM。
- v1 不做交互式浏览器 SSO 同意流程（预留 Phase 2 `aegress-broker`）。
- 不承诺兼容非 Linux 节点（依赖 iptables REDIRECT、`SO_ORIGINAL_DST`、`SO_MARK`）；Windows 节点不支持注入。

## 2. 组件与职责

```text
┌──────────────────────────── Control Plane (Go, namespace: aegress-system) ───────────────────────────┐
│ aegress-controller (leader-elected active + hot standby)                                              │
│  ├─ Admission Webhook (/mutate, TLS 10443; 所有副本可服务)                                              │
│  ├─ CRD Controllers (leader)                  ── watch EgressPolicy / CredentialProvider / Set / RuleSet│
│  ├─ Secret resolver (leader)                  ── 只读带 aegress.io/credential=true 标签的 Secret       │
│  ├─ CA Manager (leader)                       ── Control CA + Workload CA；签发 gateway CSR/中间 CA    │
│  ├─ Identity Discovery (leader)               ── 拉取 K8s OIDC issuer/JWKS、企业 IdP 元数据并推送       │
│  ├─ Snapshot Compiler + gRPC Server (:10444)  ── leader 编译并流式推送版本化快照（policies/jwks/creds/certs）│
│  └─ (可选) Refresh-token Lifecycle Manager    ── leader 单写者刷新并轮换 SSO refresh token              │
└───────────────────────────────────────────────────────────────────────────────────────────────────────┘
                 ▲ mTLS gRPC 双向流 watch：快照推送 + ACK/NACK + 心跳/续租 + 状态上报   ▲ AdmissionReview (kube-apiserver)
                 │                                                               │
┌────────────────┴──────────────────────────── Data Plane (Rust) ──────────────┴─────────────────────────┐
│ aegress-gateway (mode A: DaemonSet hostPort 15080 | mode B: Deployment + ClusterIP Service 15080)     │
│  ├─ aegress-proxy      TLS 服务端认证隧道监听, PROXY v2 + TLV 0xE0 身份 JWT, ClientHello/SNI peek,      │
│  │                     TLS MITM (rustls + rcgen) / passthrough, HTTP/1.1 + HTTP/2, SSE streaming      │
│  ├─ aegress-policy     PDP: 身份 claim 映射、策略选择、deny-overrides、L7/MCP 匹配（不含任何凭证类型）  │
│  ├─ aegress-credential CDP: provider 实现、RFC 8693/7523/CC/refresh、per-identity token cache、注入、    │
│  │                     可选发送方约束（DPoP / mTLS 绑定令牌，默认关闭）                                  │
│  └─ admin :15090       /healthz /readyz /metrics；无公网暴露                                          │
│                                                                                                       │
│ 在每个被注入的 Pod 内：                                                                                │
│  ├─ aegress-redirector (native sidecar in initContainers, restartPolicy: Always)                      │
│  │    listen 127.0.0.1:15001；SO_ORIGINAL_DST；读 projected SA token；SO_MARK=1 防回环；               │
│  │    TLS（服务端认证，ServerName=gateway service DNS）到 gateway，发送 PROXY v2 + TLV 0xE0 身份 JWT，双向转发│
│  └─ aegress-init (普通 init container)                                                                │
│       合并 workoad CA 到共享 emptyDir；安装 iptables REDIRECT、阻断未标记 QUIC 与 IPv6；等待 redirector │
└───────────────────────────────────────────────────────────────────────────────────────────────────────┘
                 ▲                                                                  │
                 │ CNI: 托管 Pod 只能到 DNS + gateway（L4 护栏）                      ▼
         ┌───────┴────────┐                                        ┌──────────────────────────────┐
         │ Cilium CNI      │  L3/L4 policy, DNS, metadata deny,     │ External / Internal APIs     │
         │ (customer)      │  CiliumEgressGatewayPolicy → 稳定 IP   │ MCP servers, IdP token endpt │
         └────────────────┘                                        └──────────────────────────────┘
```

### 2.1 为什么需要 redirector sidecar，而不仅是 init container？

用户原始诉求是“注入 init container 完成 iptables 拦截重定向”。在 Linux netns 中，只靠一个执行完就退出的 init container 无法接收被重定向的连接；必须有一个进程持续监听 `127.0.0.1:15001`。同时，跨节点/跨 Service 重定向到外部 gateway 会丢失原始目的地址（`SO_ORIGINAL_DST` 只在执行 REDIRECT/DNAT 的同一个 netns 内有效）。

因此设计为：

- `aegress-init`（init container）完成所有一次性内核配置：iptables、CA bundle、IPv6/QUIC 兜底，并等待 sidecar 就绪；
- `aegress-redirector` 作为 **Kubernetes 原生 sidecar** 放在 `initContainers` 列表前部（`restartPolicy: Always`，K8s ≥ 1.29），在用户自己的 init container 运行之前就已监听；这样即使用户 init container 访问外网，也会经过 gateway 策略；
- redirector 取到 `SO_ORIGINAL_DST` 后，经 TLS（服务端认证）用 PROXY protocol v2 + TLV `0xE0` 身份 JWT 发往 gateway，使 gateway 无论部署在 node 还是 Service 后面，都能看到**真实原始目的 IP:port** 并据此建连；
- 兼容旧集群时可切到 `classic-sidecar` 模式（redirector 放进 `containers`，用户 init container 在 iptables 安装前运行、不经过 gateway——文档明确标注该安全差异）。

### 2.2 控制面 vs 数据面

| 关注点 | 归属 | 说明 |
| --- | --- | --- |
| K8s API / CRD / Admission | Go 控制面 | controller-runtime watches；CRD OpenAPI 校验 + 控制器编译校验 |
| CA / 证书签发 / 轮换 | Go 控制面 | 根 CA 私钥只存在于控制面 Secret（建议接 KMS/HSM）；gateway 通过 CSR 获取服务证书与 MITM 中间 CA 证书，中间 CA 私钥在 Rust 进程内生成、不离开 gateway |
| 策略编译 | Go 控制面（leader 单写者） | 校验引用、合并归属、检测冲突、解析 Secret、产出带版本号与 `valid_until` 的 Snapshot |
| 快照分发 | Go → Rust：mTLS gRPC 双向流 watch | 数据面订阅；控制面按 **内容寻址分块 + zstd 压缩 + Manifest 提交** 做增量推送（只发 gateway 缺失的块）；数据面回 ACK/NACK、心跳与状态；控制面续租 `valid_until`；数据面不直接 watch K8s API |
| 身份验签 | Rust 数据面 | 使用快照内的 issuer/JWKS 本地验签，不逐请求访问控制面/IdP/API Server |
| 策略决策（PDP） | Rust 数据面 | 本地内存索引，无网络调用；`aegress-policy` 不引用任何 secret 类型 |
| 凭证换取/缓存/注入（CDP） | Rust 数据面 | 仅对 `aegress-credential` 可见；按身份/受众隔离缓存；网络调用只发生在缓存 miss/刷新时，带超时、熔断、并发上限；可选发送方约束（DPoP / mTLS）同样只在 CDP 内存持有证明密钥/证书 |
| SSO refresh token 轮换 | Go 控制面（leader 单写者） | refresh token 轮换不能多副本并发刷新，否则互相作废；由控制面生命周期管理器单写者刷新、回写 Secret、经快照推送当前 access token |
| Webhook 注入内容 | Go 控制面 | init/sidecar 镜像、iptables 拦截配置、网关地址/ServerName、control CA、workload CA 公钥、projected token audience |
| Sidecar → Gateway 隧道 | Rust redirector + Rust gateway | TLS **服务端认证**（gateway 服务证书由 Control CA 签发，sidecar 校验 ServerName）+ PROXY v2（保留原始目的地址）+ TLV `0xE0` 携带 compact JWT 身份；v1 不在该隧道做 client-cert mTLS，后续可加 |
| Gateway → Control Plane 通道 | Rust gateway + Go 控制面 | gateway 持有 Control CA 签发的服务证书作为客户端证书，与控制面建立 mTLS gRPC 双向流（`WatchSnapshots`），接收策略/凭证/证书快照推送 |

### 2.3 端口约定

| 端口 | 组件 | 用途 |
| --- | --- | --- |
| `15001/tcp`（127.0.0.1） | redirector sidecar | 接收 Pod netns 内被 REDIRECT 的连接（源码只监听 loopback） |
| `15080/tcp` | gateway | TLS 服务端认证隧道监听（sidecar 校验 gateway 服务证书）：PROXY v2 + TLV `0xE0` 身份 JWT + 原始字节流；DaemonSet 模式通过 hostPort 暴露，Service 模式通过 ClusterIP Service 暴露 |
| `15090/tcp` | gateway | `/healthz`、`/readyz`、`/metrics`（集群内抓取；不暴露到集群外） |
| `15091/tcp` | gateway（可选，默认关闭） | 性能剖析端点（`/debug/pprof/*`，Rust CPU/heap profile、runtime 快照）；仅集群内剖析/可观测命名空间可达，需显式开启（见设计 03 §10.4） |
| `10443/tcp` | controller（所有副本） | Admission Webhook `/mutate`（HTTPS；Service `aegress-webhook` 443 → 10443） |
| `10444/tcp` | controller（leader 服务） | Snapshot gRPC（mTLS）：`Enroll`/`Renew` 与 `WatchSnapshots` 双向流；Service `aegress-controller` 暴露 10444 |
| `9090/tcp` | controller | controller 自身 metrics（可选） |
| `6060/tcp` | controller（可选，默认关闭） | Go `net/http/pprof` 与 profiling 管理端点（仅集群内，见设计 04 §10.3） |
| `8080/tcp`（Phase 2） | aegress-broker | 交互式 OAuth 回调 / device flow / 管理 API（仅集群内+Ingress） |

### 2.4 控制面 → 数据面：gRPC 双向流 watch 增量块推送（摘要）

- 数据面启动并通过 `Enroll` 获取证书后，主动拨 controller Service `:10444` 建立 **mTLS gRPC 双向流** `WatchSnapshots`：数据面发送 Hello（`instance_id`、`last_applied_version`、`known_block_digests`）并持续发送 ACK/NACK、心跳与运行状态；控制面在快照变化时先发送 gateway 缺失的 `SnapshotBlock`（仅脏块/新块），再发送 `SnapshotManifest`（version、`valid_until`、块引用列表、`manifest_digest`）作为提交点；版本未变时只续租 `valid_until`。
- 数据面**不 watch Kubernetes API**，也不依赖 xDS 或逐请求回调；控制面 leader 是快照编译与版本号的唯一写者；快照按 namespace/provider/JWKS/gateway TLS 内容寻址分块（block-level CAS），未变化块跨版本、跨 gateway、跨 leader 重启复用；块传输使用 zstd 压缩；数据面校验所有块摘要后原子替换运行时（`ArcSwap`）。
- 失败语义：缺块/摘要错误时 NACK（可携带 `missing_digests`，控制面补发同版本缺失块一次）；NACK 保留旧运行时；断流在 `valid_until` 内继续服务，超时 fail-closed；重连使用指数退避并携带 `last_applied_version` 与 `known_block_digests`。详见 [设计 04](04-control-plane-and-cilium.md)。

## 3. 两种数据面部署模式

两种模式运行**完全相同的 Rust gateway 二进制与配置**，差异只在：

| | DaemonSet（node-local） | Deployment + Service（cluster service） |
| --- | --- | --- |
| 访问路径 | sidecar 拨 `<status.hostIP>:15080`（hostPort 由 Cilium eBPF 或 CNI portmap 暴露） | sidecar 拨 `aegress-gateway.<ns>.svc:15080`（ClusterIP，kube-proxy 或 Cilium eBPF LB） |
| 延迟 / 故障域 | 同节点，少一跳；单节点故障只影响本节点新连接 | 跨节点负载均衡；可多副本、PDB、反亲和、HPA |
| 源 IP 稳定性 | 节点 IP；可按节点做出口策略 | 由 Cilium Egress Gateway 选择 gateway Pod 做稳定 SNAT IP |
| Cilium 依赖 | 依赖 hostPort 实现（`kubeProxyReplacement=true` 时由 Cilium eBPF 处理；需集成测试验证策略可见性） | 标准 Service 负载均衡，Cilium 原生支持 |
| TLS ServerName | 两者都用 `aegress-gateway.<ns>.svc`（拨号地址与校验名解耦）；服务证书 SAN 同时覆盖 `.svc` 全称 | 同左 |
| 快照/控制面连接 | 相同：拨 controller Service | 相同 |
| 适用场景 | 低延迟、节点级隔离、希望出口就近；节点数适中 | 不想依赖 hostPort、需要平滑扩缩容、Cilium 策略最简 |

模式选择：

- 集群默认值由 Helm value / controller flag 指定；
- Pod 可通过 annotation `aegress.io/gateway-mode: node|service` 覆盖；
- Helm 可部署 `daemonset`、`deployment` 或 `both`（`both` 时默认 mode 决定注入地址，另一模式可作为迁移/回退路径，Service 名称区分 `-node` / `-svc`）。

> 注意：DaemonSet 模式下 hostPort 对 Cilium NetworkPolicy 的可见性必须在目标 Cilium 版本上实测（Cilium eBPF hostPort 可能在 socket 层完成转换）。若不可行，回退方案是：DaemonSet 用 `hostNetwork` + Cilium Host Firewall，或统一使用 Deployment+Service 模式。详见 [设计 04](04-control-plane-and-cilium.md)。

## 4. 一次 HTTPS 请求的完整生命周期

以下以 `curl https://api.openai.com/v1/responses`（POST）为例，Pod 带 `aegress.io/inject: "true"`，策略允许 `api.openai.com` + `/v1` + `POST`，并通过 `CredentialRuleSet` 注入 OpenAI OAuth2 换取的短期 token。

1. **准入**：Pod 创建时 webhook 命中 label/annotation 触发条件；按 Pod 的 namespace + serviceAccount 找到选中该身份的 `EgressPolicy`，合并出 `InterceptionConfig`（例如 `mode: external`，ports 80/443，排除集群 CIDR）；向 Pod 注入：
   - `aegress-redirector`（initContainers 首位，native sidecar）：监听 `127.0.0.1:15001`，只读挂载 projected SA token（audience 可配置，默认 `aegress`）与 control CA 公钥；
   - `aegress-init`（initContainers 次位）：携带拦截配置、workload CA 公钥；共享 emptyDir `aegress-ca`；
   - 所有应用容器：挂载 `/var/run/aegress/ca`（只读），设置 `SSL_CERT_FILE`、`REQUESTS_CA_BUNDLE`、`CURL_CA_BUNDLE`、`NODE_EXTRA_CA_CERTS`、`GIT_SSL_CAINFO`、`AWS_CA_BUNDLE` 等环境变量指向合并后的 CA bundle；
   - annotations：`aegress.io/injected: "true"`、`aegress.io/gateway-mode`、`aegress.io/policy-revision`（仅审计用）。
2. **初始化**：`aegress-init` 写入 CA bundle；安装 iptables OUTPUT 规则（把目标为 external / 指定 CIDR、端口 80/443 的 TCP 流量 REDIRECT 到 `127.0.0.1:15001`，排除集群 CIDR/指定排除网段、loopback、mark=1），安装 filter 规则阻断未标记的 UDP 443/80（QUIC）与 IPv6 出站（fail-closed）；轮询确认 `127.0.0.1:15001` 已监听后退出。若初始化失败，Pod 启动失败（不会在无保护状态下运行）。
3. **捕获**：`curl` 发起 TLS 连接，DNS 由集群 DNS 解析（Cilium 允许），TCP 包在 Pod netns 被 REDIRECT 到 `127.0.0.1:15001`。
4. **转发到 gateway**：redirector accept 后通过 `SO_ORIGINAL_DST` 取得原始目的 `api.openai.com` 解析出的 IP:443；读取 SA token；以 `SO_MARK=1` 拨 gateway（node IP 或 Service），TLS 校验 `aegress-gateway.<ns>.svc`（ServerName 与拨号地址解耦，TLS 为服务端认证）；发送 PROXY v2 头（src=Pod IP:ephemeral，dst=原始目的 IP:443）+ TLV `0xE0` 身份 JWT + 原始 TLS 字节流。redirector 自身流量带 mark=1，绕过 iptables REDIRECT，不会回环。
5. **身份验签**：gateway 读取 PROXY v2 与 TLV `0xE0` 中的 compact JWT；用快照内 JWKS 验证 JWT（issuer、audience、签名算法白名单、`exp`/`nbf`、时钟偏差）；映射为 `WorkloadIdentity{namespace: team-a, serviceAccount: research-agent, subject: system:serviceaccount:team-a:research-agent, ...}`。失败 → 关闭连接并记录 `identity_invalid`。
6. **TLS 预检（PDP）**：gateway peek ClientHello 得到 SNI `api.openai.com`。按身份选择生效策略（EgressPolicy）；评估 SNI/port 层规则：存在允许 `api.openai.com` 的 allow 规则 → 需要 MITM；无 host-level deny；不命中 passthrough → 进入 TLS 终止。
7. **TLS 终止**：gateway 用 workload 中间 CA（本 gateway 专属中间证书，私钥由 rustls/rcgen 在本机持有）动态签发 `api.openai.com` 叶证书（内存 LRU 缓存），完成 TLS 握手；协商 ALPN `h2` 或 `http/1.1`。`curl` 校验叶证书 → 链到注入的 workload root CA → 成功。
8. **L7 决策（PDP）**：解析 HTTP 请求；收集所有 enabled allow/deny 规则匹配结果：
   - host `api.openai.com` ✓，path `/v1/responses` 匹配前缀 `/v1` ✓，method `POST` ✓；无 deny 命中 → **ALLOW**；匹配到 allow 规则 `allow-openai`（其引用 `CredentialRuleSet: openai-rules`）。
9. **凭证解析（CDP）**：`openai-rules` 中精确匹配 `https + api.openai.com + pathPrefix /v1 + POST` 的规则 → `CredentialSet: openai-prod` → `CredentialProvider: openai-exchange`（类型 `OAuth2TokenExchange`）：
   - token cache 以 `(provider, identity/subject token 摘要, audience/resource/scopes)` 为 key；未命中时以域内身份 token 作为 `subject_token` 向企业 IdP 发起 RFC 8693 交换，客户端认证用 gateway 自己的 `private_key_jwt`（key 来自控制面快照，仅 gateway 可见）；
   - 得到短期 access token（TTL 受 token `expires_in`、`maxTtl`、subject token 剩余有效期共同约束），缓存并返回给注入层；
   - 注入层剥离客户端自带的 `Authorization`（防伪造），在 overwrite 模式下设置 `Authorization: Bearer <upstream-token>`；在 placeholder 模式下仅当客户端发送了占位值时才替换。
10. **上游转发**：gateway 以原始目的 IP:443 建连（rustls 校验上游证书，SNI/Host 使用 `api.openai.com`；上游根证书 = 系统根 + 可选自定义根）；发送注入后的请求；响应流式回传（SSE/分块响应边读边 flush，不整包缓冲）。
11. **审计与指标**：记录一条结构化审计事件：身份、策略版本、命中规则、动作、域名/路径（不含 query 值）/method、凭证名称（**不含值**）、上游状态码、耗时、字节数；更新 Prometheus 指标。
12. **变更传播**：若运维随后删除了 `CredentialSet` 或新增了 deny 规则，leader 控制面只重建脏块并生成新 `SnapshotManifest`，通过数据面订阅的 mTLS gRPC 双向流（watch）推送新块 + Manifest；gateway 校验块摘要、`manifest_digest`、版本单调性与 `valid_until` 后发送 ACK，并原子切换 `ArcSwap` 运行时，后续新请求（包括同一 keep-alive 连接上的新请求）立即按新快照评估；被删除的策略/凭证按 fail-closed 处理（拒绝，而不是“无策略放行”）。若 gateway 暂时无法连接控制面，则在 `valid_until` 宽限期内继续使用最后一个有效快照，超过宽限期后拒绝新请求并令 `/readyz` 失败。

### 4.1 LLM / SSE 快速透传路径（设计 stance）

LLM 调用是本网关最重要的放行对象，但 Aegress **不解析或改写 LLM 流量**，而是把它当作白名单目标走最短路径：

```text
TLS 预检（SNI/host 预检）→ TLS 终止（叶证书缓存命中免签发）
  → 解析 HTTP 头（Host/method/path，不读 body）
  → PDP：命中 enforce allow 且无 deny（白名单）
  → CDP（仅当该 allow 规则引用凭证规则集）：注入请求头 / 可选发送方约束
  → 上游连接（复用连接池）→ 请求体流式转发 → 响应体流式回传（SSE/分块逐块 flush）
```

- 不对 LLM 请求体/响应体做 JSON 解析、schema 校验、内容过滤、Token 计数、响应缓存或改写；`Content-Type` 原样转发；
- 唯一可能读取请求体的场景是策略中存在 `mcp` 条件且请求为 `application/json` 的 POST：按设计 02 §3.6 最多缓冲 1 MiB 的单个 JSON-RPC 对象用于工具/方法匹配，其余情况请求体一律流式；
- 响应不因策略或审计被缓冲；审计只记录元数据（host/path/method/status/字节数/latency），不记录 body；
- 因此 LLM/SSE 路径的内存占用与 body 大小无关（有界连接/流缓冲），延迟开销主要是 TLS 终止与头部处理。

## 5. 身份与信任模型（摘要）

- **Workload → Gateway**：Pod 只读挂载到 redirector 的 projected bound SA token（audience 可配置）。应用容器无法读取该卷（Kubernetes 卷挂载按容器隔离）；token 受众不是 Kubernetes API，不能直接用于 API Server。redirector 在 TLS（服务端认证，校验 Control CA 签发的 gateway 证书）通道内通过 PROXY v2 TLV `0xE0` 发送 token，gateway 本地验签。可选支持 SPIFFE JWT-SVID / 企业 OIDC JWT（同样走本地 JWKS 验签）。v1 侧车隧道不做 client-cert mTLS，通道内身份由 JWT 承载；后续可增加 sidecar 客户端证书模式。
- **Gateway → Control Plane**：gateway 启动时用 bootstrap token 完成 TLS 上的注册与 CSR 签发（服务证书 + 每 gateway 独立的 MITM 中间 CA 证书），之后以服务证书作客户端证书建立 mTLS gRPC 双向流，**watch 控制面快照推送**（订阅 + ACK/NACK + 心跳 + 续租）。gateway 不直接 watch Kubernetes API，也不逐请求调用控制面。
- **Workload 信任**：应用容器只信任 Workload Root CA（公钥）合并到系统根；Control CA 与 Gateway 控制连接凭证从不注入应用容器。Workload Root CA 私钥只在控制面（建议 KMS/HSM），MITM 中间 CA 私钥只在其所属 gateway 内存中。
- **Gateway → Upstream**：默认严格校验上游 TLS（系统根 + 可选自定义根），禁止 `insecureSkipVerify`。需要 mTLS 或证书固定的上游使用 `action: passthrough`（仅按 SNI/port/destCIDR 放行，不解密、不注入凭证）；需要 mTLS 发送方约束的上游按 provider `senderConstraint.mode: mtls` 在 gateway 重新发起上游 TLS 时使用客户端证书。
- **Gateway → IdP**：token endpoint 走 TLS 校验，支持自定义 CA；每个 provider 独立配置客户端认证方式；client secret / 私钥只存在 gateway 内存（由控制面 mTLS 快照下发）。启用可选发送方约束时，DPoP 证明密钥或 mTLS 客户端证书/私钥同样只存在 CDP 内存，控制面只负责把 Secret 值经 mTLS 快照下发，从不使用这些密钥。

## 6. 与 Cilium 的分工（摘要）

| 层 | 负责组件 | 内容 |
| --- | --- | --- |
| L3/L4 隔离与白名单 | **Cilium** | 托管 Pod 只允许 DNS + gateway:15080（以及显式不代理的集群内 L4 依赖）；gateway 仅允许来自托管 Pod 的 15080 入站；metadata/敏感 CIDR 用 Cilium deny 策略阻断 |
| 稳定出口 IP / SNAT | **Cilium** | `CiliumEgressGatewayPolicy` 选择 gateway Pod，为出口提供固定源 IP；业务 Pod 不再直接出网 |
| 透明捕获 | **Aegress**（init + redirector） | 把目标 TCP 端口/网段重定向到本地 redirector，保持原始目的地址送到 gateway |
| TLS 终止 / 重签 | **Aegress**（gateway） | SNI 识别、受控 MITM 或 passthrough、上游 TLS 校验 |
| L7 策略（L7 deny / allow / audit） | **Aegress**（gateway PDP） | 域名、路径前缀、method、MCP 工具级；Cilium deny 策略不支持 L7/FQDN deny |
| 凭证经纪 | **Aegress**（gateway CDP） | 身份换凭证、缓存、刷新、按精确目的地注入 |
| DNS 策略 | **Cilium** + CoreDNS | 解析由集群 DNS 完成；需要限制可解析域名可用 Cilium DNS policy；Aegress 不做 DNS 代理 |

**禁止事项**：不要对 Aegress 托管 Pod 同时应用 Cilium L7（HTTP/Kafka/DNS L7）规则——Cilium L7 会在 Pod netns 安装到自身 Envoy 的重定向，与 Aegress 的 redirector 冲突并导致双重解密/绕过。Cilium L7 规则可以继续用于非 Aegress 托管的普通负载。

## 7. 失败模型与默认姿态（摘要）

| 场景 | 行为 |
| --- | --- |
| 身份 token 缺失/过期/验签失败/audience 不匹配 | 拒绝连接，记录 `identity_*`；不回落默认身份 |
| 无策略选中该身份 | 默认拒绝所有（`no_policy`） |
| 规则无匹配 | 默认拒绝（`default_deny`） |
| 策略/凭证规则/Secret 被删除或引用失效 | 编译失败或运行时视为缺失；相关请求拒绝（fail-closed），不会“无策略放行” |
| 所需凭证换取失败/IdP 不可达/超时 | 若规则要求凭证：返回 `503 credential_unavailable`（或 `502` 交换失败），**不转发上游** |
| gateway 未收到首个可应用 manifest / manifest 过期超过宽限期 | `/readyz` 失败；监听器拒绝新连接（可配置 `onStaleSnapshot: deny|allow`，默认 deny） |
| 控制面短暂不可用（宽限期内） | 使用最后一次有效快照继续服务；超过宽限期按上一条处理 |
| sidecar 无法连接 gateway（gateway 故障/网络策略阻断） | 连接被关闭/拒绝，不回退直连（fail-closed） |
| init container 失败 | Pod 不启动（避免无保护运行） |
| 上游 TLS 校验失败 | 返回 `502 upstream_tls_error`，不降级跳过校验 |
| 上游 401（凭证过期/被吊销） | 仅对可安全重放的请求（无 body 或 body 已在限额内缓冲且可重放）刷新一次并重试一次；否则原样返回上游响应 |
| 重定向目标命中 metadata / loopback / link-local | gateway 建连前直接拒绝（`destination_blocked`），即使策略误配 allow |

## 8. 关键设计原则

1. **不可信输入不进控制流**：所有网络输入（PROXY v2、ClientHello、HTTP、JWT、JSON-RPC）都有长度上限与解析失败路径；禁止 panic/unwrap；自写解析器需 fuzz。
2. **凭证最小暴露面**：凭证只在 gateway CDP 内存；PDP crate 无凭证类型；日志/指标/审计永久脱敏；缓存有界；不落盘。
3. **有界一切（Bounded Everything）**：连接数、并发流、请求体缓冲、头大小、缓存条目、队列长度、重试次数、日志速率全部可配置上限；过载时显式拒绝（503/429）而非 OOM。
4. **无动态代码**：无 WASM、无脚本引擎、无运行时表达式；策略模型是封闭的类型化 DSL。
5. **Fail-closed 优先，显式降级**：安全相关失败一律拒绝；为迁移提供 `audit` 模式与显式的、可审计的 `allow` 开关（见安全文档）。
6. **原子快照切换与增量下发**：策略、JWKS、证书、凭证配置按内容寻址分块（block-level CAS），控制面只推送 gateway 缺失的脏块，再由 `SnapshotManifest` 提交完整运行时集合；数据面校验后整体原子替换，不做零散可变全局状态。
7. **可观测与可剖析性内建（Profiling-ready）**：热路径从一开始就按阶段打点为低基数指标与稳定命名 trace span；Go 控制面预留 `pprof` 与 `runtime/metrics`，Rust 数据面预留 `pprof-rs`/`tokio-metrics`/jemalloc 堆剖析与可选 Pyroscope 推送；剖析端点默认关闭、独立端口、仅集群内可达、单并发限时，且不进入请求热路径。详见设计 03 §10.4、设计 04 §10.3。

## 9. 预期仓库结构（实现阶段）

```text
cmd/aegress-controller/        Go 控制面入口
internal/
  controller/                  CRD reconcilers, webhook, snapshot compiler, CA, enrollment, gRPC server
  cilium/                      (可选) CNP 生成辅助
proto/                         snapshot.proto / enrollment.proto / common.proto
crates/
  aegress-proxy/               Rust gateway 主程序
  aegress-policy/              Rust PDP（无 secret 依赖）
  aegress-credential/          Rust CDP
  aegress-redirector/          Rust sidecar
  aegress-init/                Rust init helper
  aegress-common/              PROXY v2、preamble、快照类型、遥测
deploy/helm/aegress/           Chart（controller / gateway DaemonSet|Deployment / Cilium CNP / RBAC / webhook）
deploy/examples/
docs/
```
