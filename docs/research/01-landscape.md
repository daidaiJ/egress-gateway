# 调研：AI Agent / 沙箱出口网关、凭证经纪与 L4/L7 策略

> 阶段：Phase 0 方案调研（2026-12-26）。以下事实均来自公开文档、论文式草案与项目 README，链接见各节与文末；设计推论统一标注为“**对 Aegress 的启示**”。

## 1. 调研问题

1. 参考项目如何划分 **L3/L4 拦截** 与 **L7 策略/凭证注入** 的职责？
2. 沙箱/Agent 的身份从哪里来，网关如何验证身份，策略如何按身份选择？
3. 凭证如何做到“不进入负载”，如何换取、刷新、缓存、注入，以及如何避免跨域名/跨路径/跨 method 泄漏？
4. 黑白名单的优先级语义（allow/deny 关系、规则顺序、默认动作、audit 模式）哪种最适合 Agent 出口场景？
5. 如何在 Kubernetes + Cilium 环境中部署数据面（DaemonSet / Deployment+Service），并避免 WASM/脚本插件带来的长期运行风险？

## 2. 参考项目

> 按项目拆分的实现级参考原型（nono、OpenSandbox、CubeSandbox、Infisical agent-vault、strands-agents/box、smolvm、OpenKruise Agents 2026 proposals）见 [参考原型专题索引](reference/README.md)；本节保留 Phase 0 的基线调研与横向取舍。

### 2.1 NVIDIA OpenShell

**定位**：面向自主 Agent 的安全运行时。Gateway 是控制面，每个 sandbox 由 compute driver 拉起 workload + trusted supervisor，通过 kernel 隔离（Landlock、seccomp user notification 等）约束文件/进程/网络，并由 supervisor 执行网络策略与凭证替换。

**网络与策略**

- 出站连接默认拒绝；策略文件 `network_policies` 是命名规则集合，每条规则 = `binaries` × `endpoints`。
- Endpoint 支持 `host`（DNS/通配/允许 IP）、`port/ports`、`path` glob、`allowed_ips`；`protocol` 可为 `rest`、`websocket`、`graphql`、`mcp`、`json-rpc`、`tcp`。
- 检查分两阶段：**连接阶段**（host/port/binary）→ **请求阶段**（L7 method/path/query、GraphQL operation、MCP method/tool）。未设置 protocol 时仍会终止 TLS（除非 `tls: skip`），并拒绝 Host 不一致或畸形路径（如 `%2F`）的请求。
- 规则是 **无序集合、允许多条叠加**：匹配的 deny 规则永远优先于 allow；重叠时按最具体 endpoint 取 `protocol`、`tls`、`allowed_ips`、凭证等设置；更具体的 endpoint 不得放宽更宽泛 endpoint 的限制（编译期拒绝）。
- `enforcement: enforce | audit` 支持影子模式；`audit` 仍会拒绝畸形/异常请求。
- 强制阻断 loopback、link-local、unspecified（含 `169.254.169.254`），并默认阻断常见控制面端口（2379/2380/6443/10250/10255 等）。

**身份与凭证**

- **Provider Profile**（凭证类型契约：凭证名、`auth_style`、header 位置、refresh 策略、授权 endpoints、允许的 binaries）与 **Provider 实例**（真实凭证值/refresh material）分离。
- 凭证以**不透明占位符**进入 sandbox，由 proxy 仅在 profile 或显式绑定授权的 endpoint 上替换成真实值；“网络允许”不等于“凭证可用”。
- Gateway 可托管 OAuth2 refresh token 轮换（示例为 Microsoft Graph）：refresh material 不注入 sandbox，过期前刷新，轮换后的 refresh token 自动保存；access token 作为占位符替换值。
- AWS SigV4 等云签名也由 proxy 侧完成。

**对 Aegress 的启示**

- 采用 **Provider（取凭证）与注入绑定（怎么注入）分离**、再叠加可复用规则集的分层模型。
- 采用 **deny 优先 + 默认拒绝 + audit 影子模式 + 最具体匹配** 的语义。
- 凭证规则必须绑定到精确 destination；默认封禁 metadata/loopback/link-local；Host 与 SNI/权威头一致性必须校验。
- 占位符替换和“凭证可用性独立于网络 allow”是很好的默认安全姿态；Aegress 需要同时支持覆盖式注入（overwrite）以兼容不配合改造的 SDK。
- OpenShell 的 binary 级归因依赖 supervisor 与内核可信观测，Aegress 在普通 Pod 中无法可靠获得同等保证；我们用 **sidecar 隔离 token + Cilium 防绕过 + 精确凭证绑定** 作为替代。

### 2.2 OpenKruise Agents v0.6（CNCF / OpenKruise 子项目）

**定位**：Kubernetes 原生 Agent Sandbox 生命周期与运行环境（Sandbox/SandboxSet/SandboxClaim/Checkpoint/PoolAutoscaler 等），同时提供 E2B 兼容 API。v0.6.0 引入数据面组件 `traffic-proxy`（in-pod L4 执行点）与 `traffic-control-plane`（xDS 分发 + Egress Policy Enforcer）。

**两阶段出口链路**

```text
app container -> traffic-proxy (in-pod L4, kernel-side deny) -> egress gateway (Envoy + ext_proc EPE)
              -> L7 / MCP ACL / token injection -> external service
```

- L4 deny 在到达 gateway 之前完成，**L7 永远不能覆盖 L4 deny**。
- `TrafficPolicy`：按 selector 选 Pod，`egress.rules` 是**有序规则**；一旦策略选中 Pod，未匹配任何 allow 规则的出站流量默认拒绝（白名单语义）；peer 支持 `fqdn` / `cidr` / `service` / `workload`。缺 peer 字段的规则在编译期被跳过（文中明确提醒这是容易静默削弱策略的坑）。
- `SecurityProfile` / `GlobalSecurityProfile`：按 selector + `priority` 匹配，规则支持 `domains`、`schemes`、`paths`（Prefix 等）等条件；动作包括终止性的 `block`/`bypass`，以及非终止性的 `mcpToolPolicy`、`headerManipulation`、`tokenTransformation`、`audit`。
- `mcpToolPolicy` 只治理 JSON-RPC `tools/call` 的 `params.name`，可设 `defaultAction: deny` 形成工具白名单。
- `tokenTransformation`：`type: ApiKey`，`credentialRef.secret` 指向 Kubernetes Secret，`targetHeaders.names` + 模板（如 `Bearer {{ .Token }}`），`failStrategy: Block` 表示凭证缺失时 fail-closed。凭证解析与注入在 proxy 侧发生，不出现在 Pod Spec/env/Sandbox metadata，Secret 轮换无需重启 Sandbox。
- 文中给出的规模参考：每 gateway replica 4c/8Gi，3 副本；per-replica 入口+出口带宽约 1.5 Gbit/s；L4 在 node-side kernel 完成，L7 集中在 gateway。

**对 Aegress 的启示**

- “**在 Pod 内做 L4 捕获 + 在中央 gateway 做 L7/凭证**”是经过生产验证的合理拓扑；与我们的 init+redirector+gateway 设计一致。
- L4（Cilium）必须先于且不可被 L7 覆盖；Aegress 把 L4 基线交给 Cilium，并在 gateway 内部明确拒绝 metadata/loopback 等目标，避免“L7 allow 覆盖 L4”。
- `mcpToolPolicy` 的工具级白名单值得纳入 L7 模型（`match.mcp.methods/tools`）。
- OpenKruise Agents 的凭证注入止步于 **K8s Secret 静态值 + 模板**，没有解决“用域内身份向企业 IdP 换取短期凭证、自动刷新、按 identity 隔离缓存、复用凭证规则集”等问题，正是 Aegress 的差异化空间。
- 文中也明确提示：只覆盖“经 gateway 路由的流量”，root / NET_ADMIN / SYS_ADMIN 容器可绕过 in-pod ACL，需要 Kubernetes NetworkPolicy / 主机防火墙配合——这直接支持我们用 Cilium CNP 作为 L4 护栏。

> 延伸阅读：[参考原型：OpenKruise Agents](reference/openkruise-agents.md) 覆盖 v0.6 之后的 2026 proposal 系列（TLS 动作、`tcpRules`、Proxy API、OAuth2 `tokenTransformation`、HTTP Callout、Agent 身份与用户委托凭证、SPIFFE + RFC 8693、TrafficAccessToken 离线验签、虚拟接口重路由）及 `pkg/proxy` 实现边界。

### 2.3 kagent 1.x 与 Agent Substrate

**定位**：Kubernetes 原生 Agent 框架（Controller + Harness + AgentTemplate + Agent + Sessions + UI）。1.x 把 Agent 运行迁移到 **Agent Substrate**：每个 Session 对应一个 Actor，Actor 在 gVisor 或 microVM（Cloud Hypervisor + Kata）Worker 上运行，空闲时快照挂起、访问时恢复。

**EgressPolicy 与策略生成**

- 每个 Actor 的出站流量只经过 Agent Substrate 的 egress gateway；策略默认拒绝。
- 策略来源 = 从 AgentTemplate 推导的目的地（模型端点、RemoteMCPServer、HTTP/SSE tool、skill 来源、OTel collector）+ 显式 `EgressPolicy` 授权；EgressPolicy 只能增加目的地，不能移除推导出的目的地。
- `EgressPolicy.spec.destinations[]`：`origin`（scheme + DNS host + 可选 port，无 path；通配符只能是完整最左 label，如 `https://*.example.com`；通配符 origin 不允许绑凭证）+ 可选 `rules[]` 凭证规则。
- 编译期把每个 host+port 固化为一条 rule（`http` / `https` / `tls_passthrough`）；同一 host+port 同时出现 HTTP 与 HTTPS、或出现并列歧义时拒绝该策略。

**身份与连接池**

- Gateway 从客户端证书读取 Actor 的 **SPIFFE ID** 并验签；未提供证书的连接直接拒绝，不回落默认身份。
- 每个 Actor 拥有独立 upstream 连接池，即使两个 Actor 访问同一地址也不共享连接。
- 规则是**无序集合**，但对一个 destination 恰好只有一条规则生效；匹配优先级：精确 hostname > 通配 hostname；指定 port > 全端口；并列在准入时拒绝。
- 策略缓存默认 10 秒；删除策略后的缓存结果是“拒绝”而不是“无策略”。

**流量类型**

- `http`：明文 HTTP/1.1 与 h2c；按 Host 匹配。
- `https`：gateway 用为目的地签发的证书终止 TLS，读取请求，匹配后再重新发起 TLS；支持内部 HTTP/1.1 与 HTTP/2，不支持 HTTP/3。
- `tls_passthrough`：不解密，只在 TLS ClientHello 阶段按 SNI 决策。
- UDP 被阻断；SMTP/SSH 等“服务端先说”的协议不支持（网关需要读取客户端先发的字节确定 hostname）。

**凭证注入**

- 凭证来源三类：Kubernetes Secret、Agent Substrate 签发的 **Actor JWT**（下游可验证的 workoad identity）、**外部 Credential Provider**（gRPC `FetchSecret`，网关用 mTLS 调用，provider 根据请求中的 Actor SPIFFE ID 授权；带 `cacheTtl`，默认 5 分钟，`0s` 表示每次调用）。
- 凭证由 gateway 在请求经过时替换占位符：只有客户端发送了占位 header 才替换；**未发送占位 header 的请求原样放行且不带凭证**；替换失败才 fail-closed（provider 无凭证/拒绝 403，provider 不可达 503）。
- 凭证只能附在目的地的规则上，不能为未授权目的地单独编译凭证；禁止把凭证注入 Host、Content-Length、Proxy-Authorization、Cookie 等敏感/成帧 header；HTTPS 策略里禁止对通配符 origin 绑凭证；明文 HTTP 带凭证会给出警告。

**身份文档（Identity）**

- ServiceAccount caller 用 `TokenReview` 验证（K8s 本身作为 OIDC issuer）；控制器缓存成功结果最多 30 秒。
- Agent runtime 调控制 API 使用 Agent Substrate 签发的 token；下游服务可用 Actor token 识别 agent，`tokenPassthrough` 只应在信任的 destination 上开启。

**对 Aegress 的启示**

- **按 Actor/工作负载身份选择策略 + 默认拒绝 + 精确 host 绑凭证 + 禁止危险 header + 限制通配符** 是成熟的安全基线，直接吸收进 policy 校验器。
- kagent 的“占位符存在才替换、否则原样放行”减少了对客户端的强制改造，但会带来“客户端忘发占位符 → 401”的运维问题；Aegress 默认提供 **overwrite 模式**（允许规则命中即注入，并剥离客户端伪造 header），同时保留 placeholder 模式。
- kagent 凭证只覆盖 Secret / Actor JWT / 外部 secret provider；Aegress 把 **OAuth2 Token Exchange / Client Credentials / JWT Bearer / SSO refresh** 做成数据面原生能力，是明确差异。
- kagent 的 Actor 通过 SPIFFE mTLS 认证；Aegress 在不强制 SPIRE 的前提下，默认用 Kubernetes projected SA token（OIDC JWT）实现等价的身份验签，并兼容 SPIFFE JWT-SVID。
- 规则并列歧义在准入时拒绝、删除策略必须保留“拒绝”缓存，值得在 Aegress 编译器和 gateway 中沿用。

### 2.4 agentgateway 与 CB4A / WAG

**agentgateway 定位**：面向 LLM、MCP、A2A 的开源 AI 网关（Rust 数据面，支持 standalone 与 Kubernetes Gateway API 模式）。

**凭证与 Token Exchange 能力**

- `backendAuth.oauthTokenExchange` 系列：默认 RFC 8693 token exchange（入站 token 作为 `subject_token`，客户端认证方式支持 client secret basic 等，请求 `audiences`）；支持 RFC 7523 JWT bearer grant（`grantType: jwtBearer`，入站 token 作为 assertion）、Microsoft Entra On-Behalf-Of、Cross-App Access（ID-JAG，两段式：RFC 8693 换 ID-JAG → RFC 7523 向资源 AS 换 access token）、以及 **Workload Authorization Grant（WAG）**（第一段 RFC 8693 向平台 Workload Identity Provider 换 WAG，第二段 RFC 7523 + RFC 8707 `resource` 向资源 AS 换 access token；access token 以 agent 凭证为 key 缓存且不超过其有效期）。
- `jwtAuth`：按 issuer / audiences / JWKS 验签，strict / optional / permissive 模式；验签后默认从请求中移除 token，`preserveToken: true` 才保留给后续 token exchange 使用。
- `mcpAuthorization`：CEL 表达式规则，支持 `allow` / `deny` / `require`；被拒绝的 tool/prompt/resource 会从 `tools/list` 等列表响应中过滤掉，调用被拒绝的工具返回 JSON-RPC `-32602`。
- 博客明确把 agentgateway 定位为 CB4A 的 **Model A（Proxy Gateway）** 实现：PDP 决策、凭证只在出口注入；对无法做 token exchange 的目标（GitHub/Slack/Salesforce 等需要用户 OAuth 同意）采用 STS 保存 per-user token、首次缺凭证返回授权 URL（elicitation）的模式；同时指出 STS/凭证库本身成为最高价值攻击面，需要 KMS 信封加密、PDP/CDP 分离。

**CB4A（`draft-hartman-credential-broker-4-agents-00`，2026-03）**

- 三条设计原则：基于 SPIFFE/SPIRE 做身份；**PDP 与 CDP 彻底分离**（决策者不碰凭证，交付者不做策略）；任务信封只作审计证据，不作授权依据。
- 三种模式：Model A Proxy Gateway（agent 从不持有真实凭证，broker 代理请求并注入）；Model B 短期凭证铸造（broker 发短期 token，agent 直连目标，前提是目标支持短期/发送方约束凭证）；Model C 包装 + 延迟吊销（不推荐）。
- 用 DPoP（RFC 9449）做 sender-constrained token；威胁模型把 broker compromise 列为最高风险（TM-1），要求最小化常驻凭证、无 shell、受限网络等。

**WAG（`draft-carleton-workload-authz-grant-02`，2026-11，早期草案）**

- Workload Identity Provider（WIP）为每个 agent 签发短期 WAG JWT（`typ: oauth-wag+jwt`，`iss`、`sub`=agent、`aud`=目标资源 AS、`scope`、短 `exp`、`jti`）。
- Agent/网关用 RFC 7523 `jwt-bearer` grant 把 WAG 提交给资源 AS，并附 RFC 8707 `resource`；资源 AS 只需注册一次 WIP 的 issuer/JWKS，不需要为每个 agent 做 client registration；通常无 refresh token，需要时重新走 WAG；支持方（Anthropic Claude Managed Agents 等）要求校验 `jti` 防重放。
- agentgateway 通过 `backendAuth.workloadAuthorizationGrant` 实现两段式交换；WIP 拒绝返回 400，资源 AS 拒绝返回 502。

**对 Aegress 的启示**

- **Token exchange 必须成为核心一等公民**，而不是把 K8s Secret 注入当终点。Aegress 的 `CredentialProvider` 应原生支持 client credentials、RFC 8693、RFC 7523、SSO refresh token，并把 WAG 作为可插拔的实验性 provider。
- 采用 **Model A（Proxy Gateway）** 作为默认：Agent 永远拿不到真实凭证；Model B 仅在未来对支持 sender-constrained token 的目标作为可选路径。
- 接受 CB4A 的 PDP/CDP 分离：Rust 内部拆成 `aegress-policy` 与 `aegress-credential` 两个 crate，PDP 不持有 secret 类型；控制面快照分包，PDP 配置与凭证配置物理分区。
- 不照搬 CEL：agentgateway 的 MCP 授权用 CEL 很灵活，但 Aegress 选择**类型化、非图灵完备的匹配字段**，避免运行时表达式求值成本与不可预测性。
- 交互式用户 OAuth（3LO）需要持久化 per-user token store 与用户同意流程；Aegress 把它列为 Phase 2 的可选 `aegress-broker`，v1 聚焦无人值守的联邦换取与预注册 refresh token（单写者轮换）。

### 2.5 Envoy AI Gateway 与 Kubernetes WG AI Gateway

**Envoy AI Gateway**（Envoy 社区项目，WG AI Gateway 相关实现）：在 Envoy 数据面上提供 LLM 提供商接入、MCP 路由、限流与 guardrails；通过 `BackendSecurityPolicy` 在网关侧为上游注入 API key 与云厂商凭证（AWS/GCP/Azure 等），支持 OAuth/OIDC 与 MCP 认证。其强项是模型流量治理（路由、配额、可观测性、guardrail），凭证能力以“上游认证配置”形式存在。

**WG AI Gateway `proposals/10-egress-gateways.md`**（2026）：

- 提出 **reverse-proxy egress model**：复用 Gateway API 的 `Gateway` + `HTTPRoute`，新增 `Backend` 表示外部目的地（FQDN + ports + TLS 配置 + 扩展，如 `CredentialInjector`）。
- 明确把 **forward-proxy egress（动态外部主机）、network-level egress（L3/L4 CIDR 路由）、mesh-attached egress** 列为 out of scope，留给后续 GEP。
- 强调 consumer-side TLS 语义（FQDN 后端的内联 TLS、与 `BackendTLSPolicy` 的关系）与 credential injection 作为扩展点。

**对 Aegress 的启示**

- AI Gateway 的模型路由/配额/guardrail 与我们的沙箱透明出口是互补问题；Aegress 专注 **forward / transparent egress + 身份 + 凭证经纪**，不重复造 LLM 网关。
- Gateway API 风格（`targetRef`、consumer vs producer、扩展点）值得在 CRD 设计中借鉴，但 WG 明确不覆盖的透明拦截与 L3/L4 steering 正是 Aegress 的核心。
- 未来可提供 Gateway API 集成/生成器，把 Aegress 暴露为显式代理（explicit proxy）端点，供非注入工作负载使用。

### 2.6 Kuadrant 与 Istio

**Istio**：

- `AuthorizationPolicy` 的评估顺序是 **CUSTOM → DENY → ALLOW**；DENY 优先于 ALLOW；存在 ALLOW 策略时未匹配即拒绝；同类策略叠加（additive）。
- Egress Gateway 是网格出口的专用网关，常用于给出口流量固定源 IP、集中审计和策略；它需要显式 ServiceEntry / Gateway API 路由配置，适合“已知目的地集合”的显式出口，不是对任意域名的透明 forward proxy。

**Kuadrant**（2026-05 博客展示 egress gateway 用例）：

- 用标准 Gateway API `Gateway` + `HTTPRoute` 声明出口目的地；`AuthPolicy` 用 `kubernetesTokenReview` 验证工作负载 SA token，按 namespace/SA 授权；可在 AuthPolicy 的 metadata 阶段登录 Vault 并按身份路径取凭证，在 response 阶段把 `Authorization` 替换为真实 API key。
- `RateLimitPolicy` 可按 `auth.identity.username` 做每工作负载限流；`DNSPolicy` + CoreDNS 可把外部域名透明解析到 gateway IP，实现“不改代码的透明 DNS 路由”。
- 凭证注入由 AuthPolicy 的表达式/外部调用拼装，灵活但策略复杂；依赖 Istio/Envoy + Authorino + Vault 等较多组件。

**对 Aegress 的启示**

- Deny 优先、ALLOW 存在即默认拒绝的语义与 OpenShell/Cilium 一致，验证了我们 ADR-0005 的选择。
- “工作负载以 SA token 证明身份，网关换成真实凭证”与 Aegress 的身份思路一致；Aegress 的区别是把 identity 验证、凭证换取/缓存/刷新/注入做成单一 Rust 数据面的编译期能力，无需 Vault + AuthPolicy 表达式拼装，并支持标准 token exchange。
- 透明 DNS 路由（DNSPolicy）是可选集成方式；Aegress 选择在 Pod 内 iptables 重定向 + 原始目的地址保持（PROXY v2），不依赖 DNS 劫持，避免 DNS 层耦合。
- 每身份限流/配额是后续可扩展点（与 Cilium 和 gateway 指标结合），不放进 v1 核心。

### 2.7 Cilium（L3/L4 护栏与 CNI）

- **L3/L4 策略**：基于 endpoint identity（label）、CIDR、entities、service、DNS（toFQDNs）；策略选中 endpoint 后进入 default-deny；allow 规则叠加；可以限制端口/TCP/UDP/ICMP、TLS SNI（实验/较新能力）。
- **L7 策略**：HTTP（path 为扩展 POSIX 正则、method 正则、host 正则、headers）、DNS、Kafka 等；通过 node-local Envoy（DaemonSet 或嵌入 agent）代理，违反 L7 规则返回 403 而不是丢包。
- **Deny 策略**：`egressDeny` / `ingressDeny`，自 Cilium 1.9 默认启用；**deny 优先于所有 allow（包括 CiliumNetworkPolicy、Clusterwide 与 Kubernetes NetworkPolicy）**；被任一策略选中即进入 default-deny。**Deny 策略不支持 L7，也不支持 toFQDNs**（不能按 URL 或域名做 deny）。
- **Egress Gateway**：`CiliumEgressGatewayPolicy` 把选定 Pod 到特定外部 CIDR 的流量通过指定 gateway node 并以稳定 IP SNAT 出去；要求 eBPF masquerade + kube-proxy replacement；与 kvstore identity 模式、Cluster Mesh、CiliumEndpointSlice 不兼容；新 Pod 生效存在延迟。

**对 Aegress 的启示（关键）**

- 由 Cilium 承担 **L3/L4 allow/deny、DNS 可见性、metadata 阻断、稳定出口 IP**；Aegress 不再造一个全集群 L4 防火墙，只负责 Cilium 做不到的部分：**按域名/路径/method 的 L7 deny、基于身份的凭证换取与注入、L7 审计**。
- 托管 Pod 的 Cilium 策略应只允许 DNS 与到 gateway 的流量，从 CNI 层保证绕过 gateway 的 L4 出口不可能（弥补 in-pod iptables 只覆盖部分端口/协议的缺口）。
- 不要在 Aegress 托管 Pod 上叠加 Cilium L7 HTTP/DNS 规则（Cilium L7 会通过 per-endpoint Envoy 重定向，与 Aegress 的 redirector 冲突且双重解密）。
- Cilium Egress Gateway 应选择 **gateway Pod**（而非业务 Pod），为 gateway 出口提供稳定源 IP；对 sidecar 到 gateway 的流量，Cilium 策略必须显式放行。

## 3. 标准与协议要点

| 标准/机制 | 与本方案相关的要点 |
| --- | --- |
| OIDC Discovery / JWKS（OpenID Connect Discovery 1.0、RFC 8414） | issuer、`jwks_uri`、token endpoint 等元数据自动发现；gateway 用快照推送的 JWKS 本地验签，避免每请求访问 IdP/API Server |
| JWT 验签（RFC 7519/8725 最佳实践） | 固定算法白名单（拒绝 `none`、拒绝以公钥当 HMAC secret 的算法混淆）、校验 `iss`/`aud`/`exp`/`nbf`、时钟偏差上限；`kid` 轮换 |
| Kubernetes Bound ServiceAccount Token | projected token 短 TTL、受众绑定、Pod 绑定；`sub` = `system:serviceaccount:<ns>:<sa>`；OIDC JWKS 可从 API Server 获取；TokenReview 可作为在线校验（有缓存与延迟） |
| SPIFFE JWT-SVID | `sub` 为 SPIFFE ID，`aud` 为目标受众，`exp` 必填；可与 X.509-SVID/SPIFFE Workload API 配合；kagent/CB4A 均以此为身份基础 |
| RFC 8693 Token Exchange | `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`；`subject_token` + `subject_token_type`、可选 `actor_token`（委托/ impersonation 语义）、`requested_token_type`、`audience`、`resource`、`scope`；响应含 `issued_token_type`、`expires_in` |
| RFC 7523 JWT Bearer | 客户端认证（`client_assertion_type`/`client_assertion`）与授权 grant（`urn:ietf:params:oauth:grant-type:jwt-bearer` + `assertion`）；WAG 第二段、服务账号流程使用 |
| RFC 8707 Resource Indicators | `resource` 参数把 token 受众限制到指定资源，是防止 token 被拿去访问其他资源的关键 |
| RFC 8705 mTLS / RFC 9449 DPoP | 发送方约束凭证（certificate-bound / key-bound）；目标服务不支持校验时无收益，故 Aegress v1 默认 Model A，不依赖 DPoP |
| OAuth2 刷新类 grant | `client_credentials`（网关自身身份）、`refresh_token`（SSO 预授权；轮换需单写者）、`authorization_code + PKCE` / `device_code`（需要用户交互，适合后续 broker） |
| CB4A（IETF 草案） | PDP/CDP 分离、Model A/B/C、broker 是最高价值目标、审计不可抵赖 |
| WAG（IETF 早期草案） | 每个 agent 独立短期 WAG，WIP 只需注册一次，资源 AS 用 RFC 7523 + RFC 8707 兑换；无 per-agent client registration；非常早期，需实验性支持 |
| MCP 授权与工具调用 | 远程 MCP 使用 OAuth 2.1 / 资源元数据发现；工具调用承载于 JSON-RPC（`tools/list`、`tools/call`），网关可在 L7 对 method 与 `params.name` 做白名单/黑名单，并从 `tools/list` 响应过滤被拒工具（agentgateway 做法） |

## 4. 横向对比

| 维度 | OpenShell | OpenKruise Agents | kagent + Substrate | agentgateway | Istio/Kuadrant | Cilium | **Aegress（本方案）** |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 核心定位 | Agent 安全运行时 | K8s Sandbox 生命周期 + 流量 | K8s Agent 框架 + 沙箱运行时 | AI/LLM/MCP/A2A 网关 | 服务网格 / Gateway API 策略 | CNI + L3/L4/L7 策略 | Agent 沙箱 L7 出口与凭证经纪 |
| 负载身份 | Supervisor + sandbox JWT；网关侧用户 OIDC | Sandbox/team 身份 + traffic token | Actor SPIFFE ID（客户端证书） | JWT（JWKS/issuer/audience），MCP auth | SA token（TokenReview）/ OIDC | Cilium identity（label） | K8s bound SA token JWT（默认，JWKS 本地验签）+ SPIFFE JWT-SVID / OIDC |
| 透明拦截 | 内核隔离 + supervisor | in-pod traffic-proxy（L4）+ xDS | Worker/沙箱网络栈强制经 gateway | 显式反向代理/网关路由 | Istio sidecar / Gateway，显式路由 | eBPF（L3/L4）+ Envoy（L7） | init iptables + redirector sidecar + 中央 gateway（PROXY v2 保留原始目的） |
| 部署形态 | 单机 / K8s gateway + supervisor | egress gateway（Envoy）+ in-pod proxy | Substrate Worker（gVisor/microVM） | standalone / K8s | Istio Gateway + Envoy | DaemonSet agent + Envoy | **Rust gateway：DaemonSet（node-local）或 Deployment+Service**；Go 控制面 |
| 策略模型 | 无序规则，deny 优先，最具体 endpoint；enforce/audit；binary × endpoint | L4 有序白名单 + L7 优先级 profile（block/bypass/非终止 action） | 无序但每 destination 恰一规则；host/port 精确优先；默认拒绝 | 路由/后端策略，CEL（MCP authz allow/deny/require） | CUSTOM > DENY > ALLOW；allow 叠加；默认拒绝 | allow 叠加 + deny 优先（deny 仅 L3/L4） | **无序规则，deny 优先，未匹配即拒绝；audit；类型化匹配（无 CEL/无正则）** |
| L7 维度 | host/port/path/method/GraphQL/MCP/JSON-RPC | host/scheme/path prefix/block/bypass/MCP tool | host（精确/单标签通配）/port/protocol | HTTP route/MCP tool/JSON-RPC | HTTP method/path/header/JWT claims | HTTP method/path(regex)/host/header（无 deny L7） | host（精确/单标签通配）、**子路由前缀**、method、port/CIDR、MCP method/tool |
| 凭证注入 | Provider profile + 实例；占位符替换；refresh token 轮换；代理签名 | K8s Secret → header 模板；`failStrategy: Block` | K8s Secret / Actor JWT / 外部 gRPC provider；占位符存在才替换 | 多种 OAuth grant（RFC 8693/7523/OBO/ID-JAG/WAG），Secret/STS | AuthPolicy + Vault 换取/替换 | 不涉及 | **Provider/Set/RuleSet 三层；静态 Secret + OAuth2 CC + RFC 8693/7523 + SSO refresh + WAG(实验)；overwrite 默认 + placeholder 可选** |
| 按身份换取/刷新凭证 | 部分（refresh token 在 gateway） | 否 | 否（external provider 按 SPIFFE 取 secret） | 是（token exchange，缓存 keyed by agent credential） | 是（Vault + Authorize 表达式） | 否 | **是：Rust 数据面 token exchange + per-identity 缓存；Go 控制面单写者 refresh 轮换** |
| 凭证规则复用 | Profile 可复用；endpoint 绑定 | SecurityProfile 可复用，按 selector 绑定 | EgressPolicy 可复用，按引用绑定 | 后端策略绑定到 route/backend | AuthPolicy 绑定 HTTPRoute | n/a | **CredentialRuleSet（精确域名/前缀/method）→ CredentialSet → Provider；EgressPolicy allow 规则引用** |
| 长期运行风险控制 | supervisor/proxy（Rust/Go 组件） | Envoy + Go/Envoy filters，xDS | Envoy/agent + Substrate | Rust 网关 + 可选 Rego/CEL 等 | Envoy + Go/Envoy filters + WASM 等扩展 | eBPF + Envoy | **纯原生 Rust 数据面；无 WASM/脚本/CEL；全链路有界 + 快照原子切换** |

## 5. 结论：Aegress 的定位与取舍

1. **问题边界清晰**：Cilium 已经是很好的 L3/L4 策略与稳定出口 IP 方案；Aegress 不重造 L4 防火墙，而是补齐 Cilium deny 策略做不到的 **L7（域名/路径/method）拒绝、身份感知的凭证换取与注入、审计**。
2. **身份先于网络，凭证后于决策**：参考 kagent/CB4A，用可本地验签的短期域内身份（K8s SA token JWT 默认，SPIFFE/企业 OIDC 可选）作为策略与凭证换取的主体；PDP 与 CDP 严格分离，凭证值只在 CDP 内存中出现。
3. **凭证经纪是核心差异**：OpenKruise 与 kagent 主要解决“把 Secret 注入到出站请求”；Aegress 把 RFC 8693、RFC 7523、client credentials、SSO refresh、WAG 等换取链路做成原生能力，并结合 `CredentialRuleSet → CredentialSet → Provider` 实现可复用、按域名/子路由/方法精确绑定的凭证策略。
4. **策略语义统一为 deny-overrides + default-deny + audit**：与 Istio、Cilium、OpenShell 保持一致，避免多套优先级心智负担；在准入/编译阶段拒绝歧义与越权凭证绑定。
5. **实现语言与稳定性**：Go 控制面负责 K8s API、Webhook、CA/CSR 与快照分发；Rust 数据面承担全部热路径（redirector、TLS 终止、PDP、CDP、代理）。**明确拒绝将 WASM/脚本插件放进数据面**：这类 in-process 动态插件需要长期维护线性内存、宿主 ABI、插件生命周期与资源隔离，对 7×24 运行且持有凭证的出口网关来说风险不可接受。
6. **部署上同时支持 DaemonSet 与 Deployment+Service**：侧挂 sidecar 通过显式配置选择 `nodeIP:15080` 或 `service:15080`；同一 Rust 二进制、同一套证书 SAN 与快照协议，避免两套实现漂移。
7. **场景定位为 Agent 沙箱与运行时特化**：围绕不可信代码、高周转短生命周期 Pod、凭证不入沙箱、沙箱 runtime 零侵入接入与 Cilium L4 护栏做取舍；**LLM 请求不做语义处理**，在设定上就是白名单目标 + 流式快速透传（不解析、不缓冲、不改写请求/响应体），凭证经纪与可选发送方约束是该定位的核心差异点。

## 6. 参考链接

### 项目文档

- OpenShell Architecture — https://docs.nvidia.com/openshell/latest/about/architecture
- OpenShell Providers — https://docs.nvidia.com/openshell/latest/how-it-works/providers/overview
- OpenShell Provider Profiles — https://docs.nvidia.com/openshell/latest/how-it-works/providers/profiles
- OpenShell Policies — https://docs.nvidia.com/openshell/latest/how-it-works/policies/overview
- OpenShell Network Rules — https://docs.nvidia.com/openshell/latest/how-it-works/policies/network-rules
- OpenShell Policy Schema — https://docs.nvidia.com/openshell/latest/how-it-works/policies/schema
- OpenShell Inference — https://docs.nvidia.com/openshell/latest/how-it-works/inference
- OpenShell Microsoft Graph Refresh Tutorial — https://docs.nvidia.com/openshell/latest/tutorials/microsoft-graph-provider-refresh
- OpenKruise Agents Architecture — https://openkruise.io/kruiseagents/architecture
- OpenKruise Agents v0.3.0 — https://openkruise.io/blog/2026/05/27/agents-v0.3.0
- OpenKruise Agents v0.6.0 (CNCF Blog) — https://www.cncf.io/blog/2026/11/03/openkruise-agents-v0-6-0-leaping-ahead-in-agent-sandbox-security-and-automation/
- kagent Egress policies — https://kagent.dev/docs/kagent/latest/features/policies/
- kagent Egress control — https://kagent.dev/docs/kagent/latest/operations/runtime/networking-and-egress
- kagent Identity — https://kagent.dev/docs/kagent/latest/operations/runtime/identity
- kagent Agent Substrate architecture — https://kagent.dev/docs/kagent/latest/overview/agent-substrate-architecture
- kagent architecture — https://kagent.dev/docs/kagent/latest/overview/kagent-architecture
- agentgateway Credential Injection Patterns（CB4A） — https://agentgateway.dev/blog/2026-07-27-credential-injection-ai-agent-egress-cb4a/
- agentgateway Standard token exchange (RFC 8693) — https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/backend-authn/token-exchange/standard
- agentgateway JWT authentication — https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/authentication/jwt-authn
- agentgateway MCP authorization — https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/authorization/mcp-authz
- agentgateway Workload Authorization Grant — https://agentgateway.dev/blog/2026-12-16-workload-authorization-grant-agentgateway/
- agentgateway AWS IAM Credential Broker — https://agentgateway.dev/blog/2026-12-07-aws-iam-credential-broker-agentgateway/
- Kubernetes WG AI Gateway Egress Gateways proposal — https://github.com/kubernetes-sigs/wg-ai-gateway/blob/main/proposals/10-egress-gateways.md
- Envoy AI Gateway — https://github.com/envoyproxy/ai-gateway
- Kuadrant Egress Gateway for AI Workloads — https://kuadrant.io/blog/egress-gateway-ai-workloads/
- Istio Security (Authorization Policy) — https://istio.io/latest/docs/concepts/security/
- Istio Egress Gateway — https://istio.io/latest/docs/tasks/traffic-management/egress/egress-gateway/
- Cilium Network Policy overview — https://docs.cilium.io/en/stable/security/policy/
- Cilium Deny Policies — https://docs.cilium.io/en/stable/security/policy/deny/
- Cilium Layer 7 Policies — https://docs.cilium.io/en/stable/security/policy/layer7/
- Cilium Egress Gateway — https://docs.cilium.io/en/stable/network/egress-gateway/egress-gateway/

### 标准与草案

- RFC 8693 — OAuth 2.0 Token Exchange: https://www.rfc-editor.org/rfc/rfc8693
- RFC 7523 — JWT Profile for OAuth 2.0 Client Authentication and Authorization Grants: https://www.rfc-editor.org/rfc/rfc7523
- RFC 8707 — Resource Indicators for OAuth 2.0: https://www.rfc-editor.org/rfc/rfc8707
- RFC 8705 — OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens: https://www.rfc-editor.org/rfc/rfc8705
- RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP): https://www.rfc-editor.org/rfc/rfc9449
- RFC 8414 — OAuth 2.0 Authorization Server Metadata: https://www.rfc-editor.org/rfc/rfc8414
- RFC 8628 — OAuth 2.0 Device Authorization Grant: https://www.rfc-editor.org/rfc/rfc8628
- RFC 7591 — OAuth 2.0 Dynamic Client Registration: https://www.rfc-editor.org/rfc/rfc7591
- OpenID Connect Discovery 1.0: https://openid.net/specs/openid-connect-discovery-1_0.html
- SPIFFE JWT-SVID: https://spiffe.io/docs/latest/spiffe-specs/jwt-svid/
- Kubernetes Service Accounts（含 bound token）: https://kubernetes.io/docs/concepts/security/service-accounts/
- CB4A draft: https://datatracker.ietf.org/doc/draft-hartman-credential-broker-4-agents/
- WAG draft: https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/
