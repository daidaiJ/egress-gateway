# 参考原型：OpenKruise Agents — traffic-proxy、Envoy EPE 与 2026 身份/凭证 proposal 系列

> 所属专题：[参考原型专题索引](README.md)。调研对象：[openkruise/agents](https://github.com/openkruise/agents)（Apache-2.0）。快照 commit `bb9c22e68d20593df26a19994ca2e0390b5febdf`（2026-12-31），调研日期 2027-01-02。
>
> 范围说明：v0.6 的基线设计（in-pod `traffic-proxy` L4、`traffic-control-plane` xDS、Envoy + `ext_proc` Egress Policy Enforcer、`SecurityProfile`/`GlobalSecurityProfile`、`tokenTransformation`、`mcpToolPolicy`）已在 [调研：参考项目与标准 §2.2](../01-landscape.md) 覆盖；本专题不重复基线介绍，聚焦 **2026 年 proposal 系列**（TLS 动作、`tcpRules`、Proxy API、OAuth2 `tokenTransformation`、HTTP Callout、Agent 身份与委托凭证、SPIFFE Token Exchange、TrafficAccessToken JWT 离线验签、虚拟接口重路由）以及 `pkg/proxy`、`config/sandbox-gateway` 的实现边界。
>
> 注意：`docs/proposals/` 中的条目是设计与 API 提案；提案本身多次说明 CRD 字段安装不等于生效，运行时执行在外部仓库 agentio 的 `traffic-proxy` / EPE 中实现，部分能力默认关闭或仍需运行时落地。文中路径均可在该 commit 核对；设计推论统一标注为「**对 Aegress 的启示**」。

## 0. 结论摘要

OpenKruise Agents 是 Kubernetes 原生 Agent Sandbox 平台。v0.6 已建立“Pod 内 L4 执行点（`traffic-proxy`）+ 中央 Envoy EPE（Envoy + Golang filter/ext_proc）”的两阶段出口链路；2026 年的 proposal 系列把出口网关的能力边界大幅扩展：**安全 profile 的 TLS Deny/Passthrough 动作**、**`tcpRules`**、**上游 Proxy API**、**声明式 OAuth2 凭证隔离**、**命名 HTTP Callout**、**Agent 身份与用户委托凭证（Agent Token / Principal Token）**、**SPIFFE JWT-SVID + RFC 8693 Token Exchange**、**TrafficAccessToken 离线 OIDC JWT 验签**，以及 **虚拟接口 / DinD bridge 流量重路由**。

对 Aegress 最有参考价值的是：**TrafficAccessToken 的本地 OIDC 验签与 sandboxId/sandboxUid 绑定**、**User-delegated credentials 的 token 模型（`act`、加密 `userinfo`、`jti`、每请求重查）**、**SPIFFE JWT-SVID + 两阶段 RFC 8693 交换**、**OAuth2 tokenTransformation 的 `access_token: unused` 占位与正 TTL 缓存约束**、**安全 profile 的固定动作顺序与终态语义**、**TLS 动作与 `tcpRules` 的连接级评估顺序**，以及 **Proxy API 对 `Proxy-Authorization`、显式端口、失败不回退的约束**。这些提案各自仍是设计状态，Aegress 吸收语义与约束，不依赖 agentio 运行时。

## 1. 定位与总体架构

```mermaid
flowchart LR
  subgraph Pod["Sandbox Pod"]
    APP["Agent / 应用容器"] --> TP["traffic-proxy（in-pod L4）<br/>kernel-side deny · 虚拟接口重路由"]
  end
  TP --> GW["egress gateway（Envoy + ext_proc EPE）<br/>SecurityProfile / GlobalSecurityProfile<br/>block · mcpToolPolicy · headerManipulation · httpCallout<br/>tokenTransformation · proxy · bypass"]
  GW -->|"TLS Deny / Passthrough / Proxy（proposal）"| UP["外部服务 / 上游代理"]
  CP["traffic-control-plane / sandbox-manager<br/>xDS 分发 · 策略投影 · 身份服务"] -.-> TP
  CP -.-> GW
  SG["sandbox-gateway（Envoy + Golang filter）<br/>Sandbox 路由 · TrafficAccessToken 验签（proposal）"] --> Pod
  POLICY["CRD：TrafficPolicy / GlobalTrafficPolicy<br/>SecurityProfile / GlobalSecurityProfile<br/>AgentAuthenticationConfig / AgentIdentity /<br/>AgentRole / AgentRoleBinding / CredentialProvider"] -.-> CP
```

| 组件 / 路径 | 职责 | 备注 |
| --- | --- | --- |
| `pkg/proxy/`（`server.go`、`ext_proc.go`、`routes.go`、`metrics.go`） | 共享的 Envoy ext_proc 与路由分发实现 | `pkg/proxy/AGENTS.md` 自述为 sandbox-manager 与 sandbox-gateway 共享的 legacy 实现；路由只发往 Running Sandbox；禁止记录 access token 与授权头 |
| `pkg/peersecurity/` | peer 安全 | 见 §7 |
| `config/sandbox-gateway/` | Envoy + Golang filter 的 sandbox 路由网关部署模板 | `README.md` 描述 peer security（memberlist key Secret、peer TLS server/client Secret、`PEER_ALLOWED_CLIENT_CNS`） |
| `docs/proposals/20260521-traffic-policy-and-security-profile.md` | TrafficPolicy 与 SecurityProfile 基础规则模型 | 动作集合与字段模型 |
| `docs/proposals/20261026-securityprofile-tls-action.md` | TLS 连接动作 | `tls.action: Deny \| Passthrough` |
| `docs/proposals/20261109-securityprofile-tcp-rules.md` | `tcpRules` | 有序目标 TCP 规则 |
| `docs/proposals/20261118-security-profile-upstream-proxy-api.md` | 上游代理动作 | `actions.proxy.url` |
| `docs/proposals/20261005-security-profile-oauth2.md` | 声明式 OAuth2 凭证隔离 | EPE 代理授权/令牌请求并返回占位 |
| `docs/proposals/20261020-securityprofile-http-callout.md` | 命名 HTTP Callout | 通过外部 HTTP 服务执行请求/响应阶段逻辑 |
| `docs/proposals/20260924-agent-identity-and-user-delegated-credentials.md`（及 `github-oauth2-3lo-user-journey.md`） | Agent 身份与用户委托凭证 | Agent Token / Principal Token / GitHub 3LO |
| `docs/proposals/20260727-agent-dynamic-identity-spiffe-token-exchange.md` | SPIFFE JWT-SVID + RFC 8693 | `SpiffeTokenExchangeProvider` |
| `docs/proposals/20260713-traffic-access-token-jwt-verification.md` | TrafficAccessToken 离线验签 | OIDC discovery + JWKS 快照 + 本地验签 |
| `docs/proposals/20261215-traffic-proxy-virtual-interfaces.md` | 虚拟接口 / DinD bridge 重路由 | annotation + 环境变量 |
| 运行时（agentio） | traffic-proxy、EPE 等执行组件 | 外部仓库；提案的 API 与执行落地分离 |

## 2. 绕过防治与信任边界

- **L4 先于 L7 且不可覆盖**：v0.6 in-pod `traffic-proxy` 在到达 gateway 前完成 kernel-side deny；L7 不能覆盖 L4 deny。`traffic-proxy` 只覆盖经 gateway 路由的流量；root / NET_ADMIN / SYS_ADMIN 容器可绕过 in-pod ACL，需 Kubernetes NetworkPolicy / 主机防火墙配合（01-landscape §2.2）。
- **TrafficAccessToken 离线验签（20260713）**：
  - 默认关闭（Envoy filter 配置），Sandbox 通过 annotation `security.agents.kruise.io/enable-jwt-auth: "true"` 显式启用；
  - gateway 进程从 Kubernetes 加载身份提供方 CA，执行 OIDC discovery，下载 JWKS 快照并本地验签；初始化后请求路径离线；
  - 必须校验 `exp`、`iat`、`nbf`、`iss` 与非空 `sub`；绑定签名的 `sandboxId` 与 `sandboxUid` 声明到所选路由，防止一沙箱的 token 重放到另一沙箱或同名替换沙箱；
  - 启用 JWT 后移除 traffic-token 头以防泄漏；
  - 路由要求 JWT 但能力或验证器不可用时返回 503（fail-closed）；
  - 不自动刷新 CA/JWKS，密钥轮换后需要 gateway rollout；每个 gateway 进程只支持一个 issuer；不做 introspection、撤销或不透明 token。
- **Agent 身份与委托凭证（20260924）**：
  - Agent Token 绑定可信 Sandbox 信息（`namespace`、`agent_identity_name`、不可变 `sandbox_uid`），由控制面从 Sandbox 与 AgentIdentity 推导，请求方不能自断言；
  - Principal Token 的 `act` 声明携带上述三项并要求来自已验签 Agent Token；`userinfo` 以认证加密保存已验证的原始 ID Token（`iss`/`sub` 可被服务解密恢复），`jti` 每次签发随机、用于撤销，`sub` 为不透明 per-token subject；
  - Principal Token 寿命可达约 3 天，需要撤销方案（按 `jti` 撤销或明确有限延迟）；每次凭证请求都重新读取 AgentRoleBinding、重查 Sandbox、Agent 权限与用户委托，撤销立即 fail-closed；
  - GitHub Refresh Token 不返回给 Sandbox；目标范围是自行维护用户会话的 Web Agent 应用，外部门户 + headless Sandbox 的跨进程委托不在首期。
- **SPIFFE Token Exchange（20260727）**：
  - 基于 `IdentityProvider` 接口实现 `SpiffeTokenExchangeProvider`，支持 SPIFFE 模式（生产，SPIRE DaemonSet）与 client-secret 模式（开发回退）；
  - 规则：“Principal 是推导的，不是传入的”——只有经过入站边界（JWKS + `iss`/`aud`/`exp` 或入站 JWT-SVID 验证）的服务才能绑定 principal，且 principal 必须等于已验证凭证的 `sub`；
  - 默认由 `SecurityIdentityProviderGate` 关闭。
- **Proxy API（20261118）**：proxy URL 仅接受 HTTP/HTTPS、显式端口 1–65535、DNS/IPv4/方括号 IPv6 主机与可选根斜杠；拒绝 userinfo、业务路径、查询、片段以及 `direct`/`default` 特殊值；移除 SOCKS5；**HTTP(S) 不得发送或转发 `Proxy-Authorization`**；**代理失败绝不回退直连**；`Proxy` 与 `Block` 在 CEL 中互斥；运行时支持在 agentio 中单独实现，旧 gateway 不得静默忽略 proxy 动作。
- **虚拟接口重路由（20261215）**：controller 将 annotation `traffic.sidecar.agentio.kruise.io/reroute-virtual-interfaces` 转为环境变量 `AGENTIO_REROUTE_VIRTUAL_INTERFACES`（替换模板中的同名变量，保留命令行参数，显式参数如 `-k` 优先），并对接口字符串做校验；DinD bridge 捕获通过注解配置所选 `traffic-proxy` 运行时。

**对 Aegress 的启示**：TrafficAccessToken 的“OIDC discovery + JWKS 快照 + 本地验签 + 绑定 sandboxId/sandboxUid + 默认关闭 + 缺能力 503 + 用后移除 token 头”与 Aegress 的本地 JWKS 验签（设计 01 §1.4）和快照分发（设计 04）高度同构，可吸收“绑定不可变 workload UID（而非仅名称）”与“验证器不可用即 503”两条校验。Agent 身份 proposal 的“Principal 由已验证凭证推导，不能由调用方传入”应写成 Aegress token exchange / OBO 的安全不变量（设计 01 §2.3、Q3）。Proxy API 的禁止 `Proxy-Authorization`、显式端口、失败不回退可直接并入 Aegress 上游代理配置校验（设计 03 §5、设计 02 §3.10）。虚拟接口重路由可作为 Aegress Webhook/init 对 DinD / 嵌套网络捕获的参考（设计 04）。

## 3. 数据面：TLS 动作、tcpRules、Proxy 与 HTTP Callout

### 3.1 安全 profile 动作顺序与终态

- HTTP 动作按固定顺序执行，直到出现终止决策：**Block → MCPToolPolicy → HeaderManipulation → HTTPCallout → TokenTransformation → Proxy → Bypass**；`Audit` 异步运行。
- `HTTP Proxy` 可与除 `Block` 外的其他 HTTP 动作共存；`Block` + `Bypass` 同规则拒绝请求；`MCP` 检查仍可拒绝；`Bypass` 保留之前的 header 与凭证修改。
- `Proxy` 选择出口并**保留早先修改**，随后**跳过所有后续 HTTP 规则与 `tcpRules`**（跨匹配 profile）；更早的终止拒绝仍然生效；`Proxy` 与 `Bypass` 同规则时 `Bypass` 冗余。
- 运行时支持在 agentio；部署运行时能力前不应启用 proxy 策略，旧 gateway 不得静默忽略。

### 3.2 TLS 动作（20261026）

- `spec.rules[].actions.tls.action` 接受 `Deny` 或 `Passthrough`，必填、无默认值；`tls: {}` 等空值无效。
- 显式 TLS 规则只按 **domains + ports** 匹配（无 HTTP 字段）；评估可见 SNI 与原始目的端口，**first-match**；没有固定 Deny 优先级：`Deny` for `blocked.example.com` 后接 HTTP `*.example.com` 会拒绝，`Passthrough` for `private.example.com` 在 HTTP `*.example.com` 之前则透传。
- `Deny` 拒绝整个连接；`Passthrough` 不做 TLS 解密（端到端加密）直接转发，跳过后续 HTTP 规则；`tlsTermination.excludeHosts` 禁止终止而非拒绝，若选中 `Deny` 仍拒绝；无 TLS 规则匹配时保留既有行为。
- **Passthrough + Proxy**：允许 HTTP/HTTPS 的 CONNECT 隧道（显式 TLS Passthrough 可结合 Proxy 形成连接级隧道）；`Proxy` 单独使用仅限 HTTP/HTTPS，不接受客户端代理请求或客户端 CONNECT 链。
- 冲突校验：`Deny + Proxy`、`Passthrough + Proxy` 与 HTTP 字段等冲突在消费方校验；`Passthrough` 可先于通配 `Proxy` 作为直通例外。

### 3.3 `tcpRules`（20261109）

- `spec.tcpRules` 为有序命名规则列表，每条含一个或多个 `match` 与 `action`（`Allow` / `Deny`），用于没有匹配 SNI、原始 TCP 或 TLS 终止后非 HTTP 的流量；`match.cidrs` 接受单地址与 CIDR（单地址等价于 `/32` 或 `/128`）。
- 评估顺序：应用规则先行——HTTP 的 `block`/`proxy`/`bypass` 与 TLS 的 `Passthrough`/`Deny` 会跳过剩余 `tcpRules`；否则评估该 profile 的 TCP 规则，first-match；若所有 profile 都未决策，**默认 allow**。
- HTTPS 终止后非 HTTP 流量：gateway 解析外层 SNI，再按解析得到的 IP 与原始端口查 TCP 链；缺失或畸形 SNI、协议探测超时时关闭连接。
- HTTP Proxy 与 TLS Passthrough with Proxy 同时跳过 proxy 与 origin 的剩余 `tcpRules`；更早的终止拒绝仍生效。

### 3.4 HTTP Callout（20261020）

- `actions.httpCallout` 允许在请求或响应阶段调用用户自有的 HTTP 业务服务，返回要应用的修改或立即响应；外部集成方无需实现 ext_proc，EPE 负责 Envoy ext_proc 流与阶段协调。
- 策略作者选择执行阶段与显式披露的 header/body（默认仅 metadata）；完整 body 有界（上限 8 MiB / 8388608 字节，请求/响应阶段可分别配置）；`failStrategy: Block` 表示失败 fail-closed；运行时不得替换或回退到默认 provider。
- API 与运行时同样分离：安装 CRD 字段不启用执行，需要 agentio 消费并注册到生产 filter 流水线。

### 3.5 虚拟接口与 DinD bridge 捕获（20261215）

- 注解 `traffic.sidecar.agentio.kruise.io/reroute-virtual-interfaces`（如 `tap0,tap1`）使 controller 配置 `agentio-init`（独立 `traffic-proxy` 运行时）或 `agent-runtime`（all-in-one）；agentio 把到达所选接口的流量视为出站。
- DinD bridge 捕获可在 Pod 模板注解中启用，仅配置所选 `traffic-proxy` 运行时，不启动 Docker 也不选择运行时。

**对 Aegress 的启示**：安全 profile 的固定动作顺序与“终态动作跳过后续规则、更早的终止拒绝仍生效、早先修改保留”可作为 Aegress 未来扩展动作（如 header 修改、上游代理、外部 callout）的语义模板；Aegress 当前以 deny 优先 + allow 的规则模型保持简单。TLS first-match + `excludeHosts` 禁止终止的区分、`Deny` 与 `Passthrough` 的整连接语义可并入设计 02 §3.7 的 TLS 预检案例；`tcpRules` 的“未决策默认 allow”与 Aegress default-deny 相反（见 §9.3），但其“HTTPS 终止后非 HTTP 解析外层 SNI 再按 IP+端口查 TCP 链、缺失/畸形 SNI 关闭、探测超时关闭”应直接吸收到设计 02 §3.7/§3.8。Proxy API 的 `Proxy-Authorization` 禁止与不回退直连写入设计 03 §5。HTTP Callout 可列为 Phase 2 的“外部授权/修改钩子”候选，需带显式披露与有界 body、fail-closed，并评估是否与 Aegress“数据面不加载用户代码”的原则一致（外置服务与 in-process 插件不同，但引入网络依赖）。

## 4. 策略模型

| 能力 | CRD / 字段 | 语义 |
| --- | --- | --- |
| L4 白名单 | `TrafficPolicy` / `GlobalTrafficPolicy`（v0.6） | 按 selector 选 Pod；`egress.rules` 有序；peer 支持 `fqdn`/`cidr`/`service`/`workload`；策略选中后未匹配 allow 默认拒绝 |
| SecurityProfile 基础规则（20260521） | `SecurityProfile` / `GlobalSecurityProfile`，selector + priority 排序 | rule `match`：domains、schemes、ports、paths、headers、queryParams、methods；动作：block、bypass、tokenTransformation、identityInjection、mcpToolPolicy、headerManipulation、securityCheck、mirroring、rateLimit |
| TLS 动作（20261026） | `rules[].actions.tls.action` | 仅 domains/ports；first-match；`Deny` / `Passthrough`；无默认值；空值无效；冲突由消费方校验 |
| TCP 规则（20261109） | `spec.tcpRules` | 有序 Allow/Deny，match cidrs/ports；应用规则先行；无 profile 决策则默认 allow |
| 上游代理（20261118） | `actions.proxy.url` | HTTP/HTTPS、显式端口、无 userinfo/业务路径/query/fragment；CEL 互斥 Block；Proxy 为终态动作 |
| HTTP Callout（20261020） | `actions.httpCallout` | 命名 provider；request/response 阶段；默认仅 metadata；完整 body 有界 8 MiB；failStrategy Block |
| OAuth2 凭证（20261005） | `tokenTransformation` 的 OAuth2 分支 | 请求/授权/资源三类操作；`allowedGrantTypes` 仅限制参数；`customResponse` 仅扩展 EPE 生成的回复 |
| 身份与凭证 CRD（20260924） | `AgentAuthenticationConfig`、`AgentIdentity`、`AgentRole`、`AgentRoleBinding`、`CredentialProvider` | OIDC issuer、Agent 身份、RBAC、OAuth provider 与凭证提供方 |
| 速率限制（20260521 动作集合） | `rateLimit` 动作 | 在规则动作中定义，具体实现由运行时承担 |

**对 Aegress 的启示**：SecurityProfile 的字段覆盖面说明“同一个规则对象里混合 L3/L4/L7 动作”会带来复杂的动作顺序与默认决策问题；Aegress 维持 L4 由 Cilium 负责、L7 由 gateway 以 deny 优先 + default-deny 处理的清晰分层（ADR-0004、设计 02 §3.2）。可吸收的是：**显式 TLS 规则只匹配 domains/ports、first-match、无默认值**（设计 02 §3.7）、**CEL 级互斥校验**（Aegress 可用控制面编译校验实现同类冲突拒绝）、**动作终态与修改保留**的语义说明。

## 5. 身份与凭证

### 5.1 v0.6 基础

- Sandbox/team 身份 + traffic token（默认 UUID；JWT 验签为 20260713 proposal 的默认关闭能力）。
- `tokenTransformation`：`type: ApiKey`，`credentialRef.secret` 指向 Kubernetes Secret，`targetHeaders.names` + 模板（如 `Bearer {{ .Token }}`），`failStrategy: Block`；凭证解析与注入在 proxy 侧完成，不出现在 Pod Spec/env/Sandbox metadata，Secret 轮换无需重启 Sandbox。
- `mcpToolPolicy`：治理 JSON-RPC `tools/call` 的 `params.name`，可设 `defaultAction: deny`。

### 5.2 OAuth2 tokenTransformation（20261005）

- EPE 代理授权与令牌请求，**持有真实凭证**，对客户端返回占位：`access_token: unused`，适用时 `refresh_token: unused`，并附可用 scope/过期元数据。
- 三类操作：`deviceAuthorization`（设备授权，含服务确认已有授权）、`token`、`resource`（业务资源访问）；每个分支只接受自身选项；`allowedGrantTypes` 仅限制该参数，不绕过协议支持或服务授权。
- `customResponse` 提供 EPE 生成回复的字面 JSON 扩展；EPE 拒绝可替换 `access_token`、`refresh_token` 等标准字段的扩展；上游业务回复不做扩展。
- 凭证服务决定是否需要新授权；授权与 `CredentialProvider` 选择、Block 等由后续 EPE 集成执行；缓存仅限**正的、服务授予的缓存 TTL**，且以 token 生命周期为上限、锚定在服务请求之前；零/缺失/负 TTL 禁止缓存，不回退到共享客户端的默认值。

### 5.3 Agent Identity 与用户委托凭证（20260924）

- 参与者与凭证：Keycloak ID Token（证明终端用户）、Agent Token（证明 Agent/Sandbox workload 身份）、Principal Token（证明短时用户到 Agent 的委托）、GitHub Authorization Code / Access Token / Refresh Token、Sandbox Gateway Access Token。
- Principal Token 的声明设计见 §2；`jti` 标识 token、`userinfo` 以认证加密携带已验证 ID Token、`act` 绑定 Agent（namespace / agent_identity_name / sandbox_uid）、`aud` 限制接收方、外层 JWT 签名；Agent Token 与 Principal Token 使用非对称签名、`kid` 与 JWKS，可用同一轮换密钥集但以 `token_type` 与受众防互换。
- 初始范围：Keycloak 用户登录、Agent Token、Principal Token、GitHub OAuth2 3LO；仅支持自行维护用户会话的 Web Agent 应用；用户 ID Token 与 Sandbox Agent Token 在同一应用进程汇合；GitHub Refresh Token 不返回给 Sandbox。

### 5.4 SPIFFE JWT-SVID 与 RFC 8693（20260727）

- `SpiffeTokenExchangeProvider` 满足 `IdentityProvider` 接口；SPIFFE 模式（生产，SPIRE DaemonSet）与 client-secret 模式（serverless/开发回退）。
- 支持两阶段 Token Exchange、2LO/3LO/OBO、加密的 Delegation Store、入站 JWT-SVID 验证，以及 Keycloak 参考 Authorization Server 的 SPIFFE SPI。
- 威胁模型要求：`Principal` 必须从密码学验证的入站凭证推导，等于已验证凭证的 `sub`；调用方传入的 `PrincipalName` 不可信。
- 默认通过 `SecurityIdentityProviderGate` 关闭，保持向后兼容。

### 5.5 TrafficAccessToken 离线 JWT 验签（20260713）

见 §2；补充：验证器从 Kubernetes 加载 CA 后执行 OIDC discovery 与 JWKS 快照；每个 gateway 进程只支持一个 issuer；路由未显式启用时保持既有 UUID 认证或未启用状态；JWT 能力启用不影响未开启注解的路由。

**对 Aegress 的启示**：OAuth2 tokenTransformation 的占位返回（`access_token: unused`、`refresh_token: unused`）与“EPE 持有真实凭证、正 TTL 才缓存、无缓存不回退默认”可直接对照设计 01 §2.4 的缓存语义与 Q6；`customResponse` 禁止覆盖标准字段是防降级的重要校验。Agent 身份与 SPIFFE 两个 proposal 合起来覆盖了 Aegress 的 OBO（Q3）、委托凭证、SPIFFE JWT-SVID、RFC 8693、Delegation Store 与“Principal 推导而非传入”的安全不变量，建议作为设计 01 §2.3/§2.6 与 Phase 1.5/2 的直接参考。TrafficAccessToken 的签名绑定与 503 fail-closed 语义可补入设计 04 快照过期/缺能力条款。注意其“不自动刷新 CA/JWKS、单 issuer”是提案取舍，Aegress 已有快照轮换与多身份类型，不照搬。

## 6. 审计与可观测

- **Audit 动作**：SecurityProfile 规则动作集合包含 `audit`；`Audit` 在 HTTP 动作序列中**异步运行**（20261118）。本次调研未给出审计存储格式。
- **指标**：`pkg/proxy/metrics.go` 提供 proxy 指标；`docs/proposals` 未定义统一审计 schema。
- **敏感数据禁止入日志**：`pkg/proxy/AGENTS.md` 明确要求不记录 access token、Authorization 头或其他携带凭证的请求数据。
- **sandbox-gateway**：`config/sandbox-gateway/README.md` 描述 Envoy + Golang filter 部署；`pkg/proxy` 仅将流量路由到 Running Sandbox，并保持 missing-route / invalid-port / non-running 响应一致。

**对 Aegress 的启示**：把“不得记录 access token/Authorization/携带凭证字段”列为设计 03 §10.2 的审计红线；“Audit 异步运行”与 Aegress `audit` 策略的“记录但不授予访问”（ADR-0005）语义不同，Aegress 保持同步决策 + 异步导出审计，不复制为动作流水线中的旁路项。

## 7. 部署、接入与管理面

- **Kubernetes 原生**：CRD + controller + sandbox-manager + traffic-control-plane + sandbox-gateway；运行时组件（traffic-proxy、EPE、agentio-init）位于外部 agentio 仓库。
- **API 与执行分离**：多个 proposal 明确说明仅安装 CRD 不启用执行；需要 agentio 消费 API 并注册到生产 filter 流水线；旧的 gateway 不得不识别地忽略新动作（proxy 提案要求先部署运行时能力再应用策略）。
- **sandbox-gateway peer security**：`config/sandbox-gateway/README.md` 描述可选的 peer security：memberlist key Secret、peer TLS server/client Secret、`PEER_ALLOWED_CLIENT_CNS`；部署模板含 configmap、deployment、service、rbac、serviceaccount 与 jwt-auth-rbac。
- **虚拟接口 / DinD**：通过 Pod 模板注解配置；controller 替换环境变量并保留显式命令行参数；接口字符串受校验。
- **能力门控**：SPIFFE provider 默认由 `SecurityIdentityProviderGate` 关闭；TrafficAccessToken JWT 由 Envoy filter 配置进程级关闭、Sandbox 级注解开启；OAuth2/Proxy/HTTP Callout 均需运行时落地。

## 8. 设计取舍与局限

1. **提案与实现分离**：2026 系列多为 proposal；运行时在外部 agentio，部分能力默认关闭或待集成；CRD 安装不等于策略生效。
2. **`tcpRules` 无决策默认 allow**：多 profile 都未决策时默认放行；依赖 `TrafficPolicy` 等其他层补默认拒绝。
3. **TrafficAccessToken 限制**：不自动刷新 CA/JWKS（轮换需 gateway rollout）、单 issuer、不支持 introspection/撤销/不透明 token、不绑定 Pod 名/namespace/UID（共享路由模型只含 sandboxId/sandboxUid）。
4. **Principal Token 寿命约 3 天**：需要撤销方案（按 `jti` 或声明有限延迟）；初始范围仅 Web Agent 应用，外部门户 + headless Sandbox 的跨进程委托不在首期。
5. **安全 profile 动作复杂度高**：HTTP 动作顺序、终态、跨 profile 跳过规则、`Block` 互斥与冲突校验由消费方承担，语义组合面较大。
6. **in-pod L4 可被高权限容器绕过**：需要 NetworkPolicy / 主机防火墙配合。
7. **`pkg/proxy` 是 legacy 共享实现**：`AGENTS.md` 自述为 legacy Envoy ext_proc 与路由分发，新增跨层依赖被限制。
8. **HTTP Callout 引入外部服务依赖**：默认仅 metadata、完整 body 有界 8 MiB、failStrategy Block，但业务服务成为请求路径上的新依赖。

## 9. 对 Aegress 的启示

### 9.1 建议直接吸收进 Aegress 实现 / 校验细则

| # | OpenKruise Agents 做法 | 证据（openkruise/agents） | Aegress 落点 | 建议 |
| --- | --- | --- | --- | --- |
| 1 | **TrafficAccessToken 离线验签**：OIDC discovery + JWKS 快照 + 本地验签；校验 `exp/iat/nbf/iss` 与非空 `sub`；默认关闭、缺验证器 503 | `docs/proposals/20260713-traffic-access-token-jwt-verification.md` | 设计 01 §1.4；设计 04 快照；设计 05 §3 | 吸收本地快照验签与 fail-closed 503；补齐 Aegress 的多 issuer/轮换差异说明 |
| 2 | **绑定不可变 `sandboxId` + `sandboxUid`**，防止重放到同名替换沙箱 | 同上 “Token Claims / Behavioral Contract” | 设计 01 §1.2；设计 04 | 身份 JWT 校验中绑定不可变 Pod UID（或等价不可变标识），不能只绑名称/SA |
| 3 | **启用 JWT 后移除 traffic-token 头**，防泄漏到上游 | 同上 “Token Acquisition Boundary” | 设计 01 §1.3/§2.5；设计 03 §4 | 转发前剥离身份/代理 token 头（含大小写变体）并纳入测试 |
| 4 | **Principal 由已验证凭证推导，不能由调用方传入** | `20260727` 威胁模型规则；`20260924` §4 | 设计 01 §2.3；Q3 | 写成 Aegress OBO / token exchange 的安全不变量与测试用例 |
| 5 | **Agent Token 绑定 namespace / agent_identity_name / sandbox_uid；Principal Token `act`、加密 `userinfo`、`jti` 撤销** | `20260924-agent-identity-and-user-delegated-credentials.md` §4 | 设计 01 §2.3/§2.6；设计 03 §10.2 | 作为 Aegress 委托凭证模型的参考；采用短 TTL + 每请求重查（Aegress 已有 per-request 策略校验） |
| 6 | **SPIFFE JWT-SVID 入站验证 + RFC 8693 两阶段交换 + 加密 Delegation Store** | `20260727-agent-dynamic-identity-spiffe-token-exchange.md` | 设计 01 §1.2、§2.2、§2.3 | 补齐 Aegress SPIFFE 身份与 exchange 细节；Delegation Store 加密可与 Q4 的 KMS/Vault 信封加密结合 |
| 7 | **OAuth2 tokenTransformation 占位返回与正 TTL 缓存**：`access_token: unused`、`refresh_token: unused`；零/缺失/负 TTL 禁缓存；`customResponse` 禁止替换标准字段 | `20261005-security-profile-oauth2.md` | 设计 01 §2.2/§2.4；设计 02 §3.5 | 用于 OAuth2 凭证提供器与客户端自助 OAuth 的占位语义；纳入缓存 TTL 校验与响应字段保护 |
| 8 | **动作固定顺序与终态语义**：Block 最先、Bypass 最后；终态跳过后续 HTTP/TCP 规则但保留早先修改；Block+Bypass 拒绝 | `20261118-security-profile-upstream-proxy-api.md`；`20260521` | 设计 02 §3.2/§3.4；设计 03 §4 | 为未来扩展动作定义确定性顺序与冲突拒绝；Aegress 当前 deny 优先模型的补充 |
| 9 | **TLS 显式规则**：仅 domains/ports、first-match、`Deny|Passthrough` 无默认值、空值无效；`excludeHosts` 禁止终止而非拒绝；选中 Deny 仍拒绝 | `20261026-securityprofile-tls-action.md` | 设计 02 §3.7 | 补入 TLS 预检规则示例：显式 TLS 规则与 HTTP 规则组合、无匹配保留既有行为、冲突校验 |
| 10 | **HTTPS 终止后非 HTTP 流量**：解析外层 SNI，再按解析 IP + 原始端口查 TCP 链；缺失/畸形 SNI 与探测超时关闭 | `20261109-securityprofile-tcp-rules.md` | 设计 02 §3.7/§3.8 | 写入 TLS 终止后非 HTTP 流量判定与超时边界；拒绝无 SNI/畸形 SNI |
| 11 | **Proxy API 约束**：HTTP/HTTPS + 显式端口、无 userinfo/业务路径/query/fragment；不发送也不转发 `Proxy-Authorization`；失败不回退直连；CEL 互斥 Block；旧 gateway 不得静默忽略 | `20261118-security-profile-upstream-proxy-api.md` | 设计 03 §5；设计 02 §3.10；设计 04 | 上游代理配置校验与 fail-closed 条款；控制面需确保 runtime capability 与策略版本匹配 |
| 12 | **HTTP Callout 数据披露与有界**：仅显式披露 header/body（默认 metadata）、完整 body 上限 8 MiB、failStrategy Block、不得回退默认 provider | `20261020-securityprofile-http-callout.md` | 设计 03 §8；设计 05 §3；Phase 2 扩展评估 | 作为外置授权/修改钩子的候选规范；引入前评估额外网络依赖与租户隔离 |
| 13 | **不记录 access token / Authorization / 携带凭证的请求数据** | `pkg/proxy/AGENTS.md` | 设计 03 §10.2；设计 05 §5 | 写入审计红线与日志脱敏测试 |
| 14 | **虚拟接口 / DinD bridge 重路由**：annotation → `AGENTIO_REROUTE_VIRTUAL_INTERFACES`；替换环境变量但保留显式命令行参数；接口字符串校验 | `20261215-traffic-proxy-virtual-interfaces.md` | 设计 04 Webhook/注入；设计 03 §7 | 为 Aegress 未来支持 DinD / 嵌套网络捕获提供注解设计与参数优先级规则 |
| 15 | **sandbox-gateway peer security**：memberlist key Secret、peer TLS server/client Secret、`PEER_ALLOWED_CLIENT_CNS` | `config/sandbox-gateway/README.md`、`pkg/peersecurity/` | 设计 04 gateway 注册/peer 认证；Q20 | 与 Aegress mTLS gRPC 控制面通道、bootstrap 认证对照；可参考限制 peer 客户端 CN 的做法 |

### 9.2 可作为 Phase 1.5/2 候选能力的参考原型

1. **用户委托凭证与 OBO**：Agent Token / Principal Token 模型、GitHub 3LO 旅程、加密 `userinfo` 与按 `jti` 撤销，直接对应 Aegress Q3（OBO 放 Phase 1.5）与 Phase 2 委托凭证；需把 Keycloak 参考实现替换为 Aegress 控制面/IdP 可插拔配置。
2. **SPIFFE JWT-SVID + RFC 8693**：两阶段交换、Delegation Store、入站 JWT-SVID 验证可作为 Aegress `CredentialProvider` / 身份类型扩展。
3. **声明式 OAuth2 凭证隔离**：EPE 代理设备授权/令牌/资源请求并返回占位，适用于客户端必须自行走 OAuth 流程但不应看到真实 token 的场景（与 nono `oauth_capture` 对比后取长补短）。
4. **HTTP Callout**：外置请求/响应处理钩子；与 Aegress“数据面不加载用户代码”原则兼容的路径是**外置服务 + 显式披露 + 有界 body + fail-closed**，可作为 Phase 2 的可选扩展；需要严格的多租户隔离与超时预算。
5. **每规则 `rateLimit` 动作**：基础规则模型已列出的动作，可作为 Aegress Phase 1.5 限流策略字段参考（与 nono 每路由限流、agent-vault 分层限流并列）。
6. **虚拟接口重路由 / DinD 捕获**：扩展 Aegress 接入面到嵌套容器网络。

### 9.3 需要保持 Aegress 自身设计、不宜照搬的点

- **`tcpRules` 无决策默认 allow**：Aegress 坚持 deny 优先 + default-deny（ADR-0005、设计 02 §3.2）；任何新规则维度都不得引入默认放行。
- **提案依赖 Envoy/ext_proc 与 agentio 运行时**：Aegress 将 Envoy/ext_proc 作为数据面底座的对照与备选评估（首选 agentgateway（Rust），调研 02），并避免“CRD 已安装但运行时尚未生效”的窗口；控制面必须先验证数据面能力（快照/版本门控）。
- **默认 UUID traffic token**：Aegress 以签名 JWT 为默认身份（设计 01 §1），不退回可复制的 UUID token。
- **TrafficAccessToken 不自动刷新、单 issuer**：Aegress 的身份 JWKS/CA 通过快照轮换（设计 04），支持多身份类型与多 issuer。
- **Principal Token 约 3 天寿命与事后撤销延迟**：Aegress 保持短 TTL + `maxStale=0`（Q6）与每请求 fail-closed 校验；长寿命委托需另行设计即时撤销。
- **HTTP 动作流水线复杂度**：Aegress v1 保持类型化、少动作、编译期校验的模型；不把 Block/Bypass/Proxy 等终态与修改保留组合成隐式规则流水线。
- **in-pod L4 依赖高权限 / 可被 root 绕过**：Aegress 将 L4 交给 Cilium CNP（ADR-0004）；v1 默认不注入边车，Pod init 只负责 80/443 DNAT 与信任 CA（调研 02）。

## 10. 与 Aegress 设计对照

| 维度 | OpenKruise Agents | Aegress（本方案） |
| --- | --- | --- |
| 形态与范围 | K8s Agent Sandbox 平台 + Envoy EPE（agentio 运行时）+ CRD 策略 | Kubernetes 原生 Agent 沙箱出口网关；Go 控制面 + 节点 DaemonSet 网关（数据面首选 agentgateway（Rust）、Envoy 对照，调研 02） |
| 流量接入 | in-pod traffic-proxy（L4）+ 中央 Envoy egress gateway（ext_proc） | Pod init iptables DNAT/REDIRECT 80/443 → 节点 DaemonSet 网关（443 SNI 现签叶证书 + TLS 终止，80 Host；默认无 redirector/PROXY v2，仅强制全量 L7 拦截时加轻量边车；调研 02） |
| 绕过防治 | in-pod kernel-side deny；root/NET_ADMIN 可绕过，需 NetworkPolicy | Cilium CNP 阻断沙箱除 DNS + 网关端口外的直连出口；Pod init iptables 纳管 80/443（调研 02）；无 SNI/非法 Host 默认拒绝 |
| 身份 | Sandbox/team 身份；traffic token（UUID 默认）；TrafficAccessToken JWT 离线验签（proposal，默认关闭）；AgentIdentity/委托凭证与 SPIFFE（proposal） | 域内身份 JWT（bound SA token 默认，SPIFFE/OIDC 兼容；设计 01）+ 透明模式评估 Cilium identity / SPIFFE mTLS（调研 02，过渡期 Pod IP→SA 映射）；OBO 放 Phase 1.5 |
| 策略模型 | TrafficPolicy（L4 有序白名单）+ SecurityProfile（selector+priority，动作流水线：block→mcpToolPolicy→headerManipulation→httpCallout→tokenTransformation→proxy→bypass；TLS 动作与 tcpRules proposal；无决策默认 allow） | 无序 deny 优先 + default-deny + audit；host 精确/单标签通配、段边界前缀、method、MCP tool；TLS 预检 `Reject/Inspect/Passthrough` |
| TLS | Envoy 终止；TLS `Deny|Passthrough` first-match（proposal）；Passthrough + Proxy 走 CONNECT 隧道 | 控制面中间 CA + 有界叶缓存；目标绑定硬化；passthrough 需目标绑定 |
| 凭证 | K8s Secret + `tokenTransformation`（ApiKey）；OAuth2 声明式隔离（proposal，`access_token: unused` 占位）；EPE 持有真实凭证 | Provider → Set → RuleSet；Static Secret、OAuth2 CC、RFC 8693/7523、SSO refresh、WAG（实验）；PDP/CDP 分离 |
| 发送方约束 | 本次调研范围未见对应设计 | provider 可选 `senderConstraint: none\|dpop\|mtls`，默认关闭、启用 fail-closed |
| 审批与限流 | `rateLimit` 动作（proposal）；无人工审批设计 | v1 不设人工审批；限流列入 Phase 1.5 候选 |
| 审计与观测 | Audit 动作异步；`pkg/proxy/metrics.go`；禁止记录凭证数据 | 结构化审计事件 + Prometheus 指标 + 分布指标；同步决策 + 异步导出 |
| 长期运行 | Envoy + Go/agentio 组件；提案与运行时分离，需能力门控 | 7×24 驻留节点网关；无 WASM/CEL/脚本；有界缓存/池 + 快照原子切换 |

## 11. 源码与文档索引（pinned commit `bb9c22e`）

| 主题 | 路径（openkruise/agents 仓库） |
| --- | --- |
| 基础规则模型（TrafficPolicy / SecurityProfile） | [`docs/proposals/20260521-traffic-policy-and-security-profile.md`](https://github.com/openkruise/agents/blob/bb9c22e68d20593df26a19994ca2e0390b5febdf/docs/proposals/20260521-traffic-policy-and-security-profile.md) |
| TLS 连接动作 | [`docs/proposals/20261026-securityprofile-tls-action.md`](https://github.com/openkruise/agents/blob/bb9c22e68d20593df26a19994ca2e0390b5febdf/docs/proposals/20261026-securityprofile-tls-action.md) |
| TCP 目的地规则 | [`docs/proposals/20261109-securityprofile-tcp-rules.md`](https://github.com/openkruise/agents/blob/bb9c22e68d20593df26a19994ca2e0390b5febdf/docs/proposals/20261109-securityprofile-tcp-rules.md) |
| 上游代理 API | [`docs/proposals/20261118-security-profile-upstream-proxy-api.md`](https://github.com/openkruise/agents/blob/bb9c22e68d20593df26a19994ca2e0390b5febdf/docs/proposals/20261118-security-profile-upstream-proxy-api.md) |
| OAuth2 凭证隔离 | [`docs/proposals/20261005-security-profile-oauth2.md`](https://github.com/openkruise/agents/blob/bb9c22e68d20593df26a19994ca2e0390b5febdf/docs/proposals/20261005-security-profile-oauth2.md) |
| HTTP Callout | [`docs/proposals/20261020-securityprofile-http-callout.md`](https://github.com/openkruise/agents/blob/bb9c22e68d20593df26a19994ca2e0390b5febdf/docs/proposals/20261020-securityprofile-http-callout.md) |
| Agent 身份与用户委托凭证 | [`docs/proposals/20260924-agent-identity-and-user-delegated-credentials.md`](https://github.com/openkruise/agents/blob/bb9c22e68d20593df26a19994ca2e0390b5febdf/docs/proposals/20260924-agent-identity-and-user-delegated-credentials.md)、[`20260924-github-oauth2-3lo-user-journey.md`](https://github.com/openkruise/agents/blob/bb9c22e68d20593df26a19994ca2e0390b5febdf/docs/proposals/20260924-github-oauth2-3lo-user-journey.md) |
| SPIFFE + RFC 8693 | [`docs/proposals/20260727-agent-dynamic-identity-spiffe-token-exchange.md`](https://github.com/openkruise/agents/blob/bb9c22e68d20593df26a19994ca2e0390b5febdf/docs/proposals/20260727-agent-dynamic-identity-spiffe-token-exchange.md) |
| TrafficAccessToken 离线验签 | [`docs/proposals/20260713-traffic-access-token-jwt-verification.md`](https://github.com/openkruise/agents/blob/bb9c22e68d20593df26a19994ca2e0390b5febdf/docs/proposals/20260713-traffic-access-token-jwt-verification.md) |
| 虚拟接口 / DinD 重路由 | [`docs/proposals/20261215-traffic-proxy-virtual-interfaces.md`](https://github.com/openkruise/agents/blob/bb9c22e68d20593df26a19994ca2e0390b5febdf/docs/proposals/20261215-traffic-proxy-virtual-interfaces.md) |
| 共享 Envoy ext_proc / 路由分发 | [`pkg/proxy/`](https://github.com/openkruise/agents/tree/bb9c22e68d20593df26a19994ca2e0390b5febdf/pkg/proxy)（`server.go`、`ext_proc.go`、`routes.go`、`metrics.go`、`AGENTS.md`） |
| Peer 安全 | [`pkg/peersecurity/`](https://github.com/openkruise/agents/tree/bb9c22e68d20593df26a19994ca2e0390b5febdf/pkg/peersecurity) |
| Sandbox Gateway 部署与 peer security | [`config/sandbox-gateway/README.md`](https://github.com/openkruise/agents/blob/bb9c22e68d20593df26a19994ca2e0390b5febdf/config/sandbox-gateway/README.md) |
| 基线与背景（Aegress 调研） | [`docs/research/01-landscape.md` §2.2](../01-landscape.md)（OpenKruise Agents v0.6 基线） |

## 12. 参考链接

- 项目主页：https://github.com/openkruise/agents
- Proposals 目录：https://github.com/openkruise/agents/tree/main/docs/proposals
- TrafficPolicy / SecurityProfile 基础模型：https://github.com/openkruise/agents/blob/main/docs/proposals/20260521-traffic-policy-and-security-profile.md
- TLS 动作：https://github.com/openkruise/agents/blob/main/docs/proposals/20261026-securityprofile-tls-action.md
- TCP 规则：https://github.com/openkruise/agents/blob/main/docs/proposals/20261109-securityprofile-tcp-rules.md
- 上游代理 API：https://github.com/openkruise/agents/blob/main/docs/proposals/20261118-security-profile-upstream-proxy-api.md
- OAuth2 凭证隔离：https://github.com/openkruise/agents/blob/main/docs/proposals/20261005-security-profile-oauth2.md
- HTTP Callout：https://github.com/openkruise/agents/blob/main/docs/proposals/20261020-securityprofile-http-callout.md
- Agent 身份与用户委托凭证：https://github.com/openkruise/agents/blob/main/docs/proposals/20260924-agent-identity-and-user-delegated-credentials.md
- SPIFFE Token Exchange：https://github.com/openkruise/agents/blob/main/docs/proposals/20260727-agent-dynamic-identity-spiffe-token-exchange.md
- TrafficAccessToken 离线验签：https://github.com/openkruise/agents/blob/main/docs/proposals/20260713-traffic-access-token-jwt-verification.md
- 虚拟接口重路由：https://github.com/openkruise/agents/blob/main/docs/proposals/20261215-traffic-proxy-virtual-interfaces.md
