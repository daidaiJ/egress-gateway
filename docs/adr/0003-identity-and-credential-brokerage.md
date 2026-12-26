# ADR-0003：身份与凭证经纪（PDP/CDP 分离、Model A 与可选发送方约束）

- 状态：Proposed（Phase 0 设计评审中）
- 日期：2026-12-26
- 相关：[设计 01](../design/01-identity-and-credentials.md)、[设计 02 §4–§5](../design/02-policy-model.md)、[设计 03 §2、§4–§5](../design/03-data-plane.md)、[设计 04 §7](../design/04-control-plane-and-cilium.md)

## 背景

Agent 沙箱运行不可信代码，长期 API Key / OAuth refresh token 一旦进入沙箱进程即可被 prompt injection、工具输出或日志窃取。参考 OpenShell、kagent、OpenKruise Agents 与 CB4A 的实践：

- 负载应只持有短期、受众绑定的域内身份凭证，网关用该身份换取/刷新目标上游凭证并注入请求头；
- CB4A 提出 PDP（策略决策）与 CDP（凭证分发）分离，以及 Model A（Proxy Gateway）/Model B（短期凭证铸造）/Model C（包装+延迟吊销）；
- 企业环境存在多种换取方式：预注册 Secret、OAuth2 Client Credentials、RFC 8693 Token Exchange、RFC 7523 JWT Bearer、SSO 预注册 refresh token、实验性 WAG；
- 部分企业上游要求发送方约束凭证（DPoP RFC 9449 / mTLS 绑定令牌 RFC 8705），但多数 SaaS 尚不支持，不能作为默认依赖。

同时需要决定：默认身份从何而来、凭证规则如何复用且不越权、多副本刷新冲突如何处理、凭证注入语义（overwrite/placeholder）、以及发送方约束是否/如何纳入。

## 决策

### 1. 域内身份：默认 Kubernetes projected SA token JWT，本地验签

- 默认使用 projected bound ServiceAccount token（受众可配，默认 `aegress`；TTL 默认 1800s，由 kubelet 轮换），卷**仅挂载到 redirector sidecar**；应用容器没有挂载点。
- redirector 经 TLS 服务端认证隧道（PROXY v2 + TLV `0xE0`）把 compact JWT 送到 gateway；gateway 用快照中 JWKS **本地验签**（RS/ES/PS 白名单，拒绝 `none`/`HS*`，校验 `iss`/`aud`/`exp`/`nbf`），映射为 `WorkloadIdentity{namespace, serviceAccount, subject, ...}`；策略按 namespace + serviceAccount 选择。
- 兼容 SPIFFE JWT-SVID 与企业 OIDC JWT（`IdentityProvider` 配置）；不强制引入 SPIRE。无策略选中 → 默认拒绝。
- 身份 token 不能访问 Kubernetes API，不作为下游凭证直接转发（除非部署方显式把 audience 配成 IdP 受众并用于 RFC 8693 subject_token）。

### 2. 凭证经纪：CB4A Model A（Proxy Gateway）为 v1 唯一模式

- 沙箱永远不持有真实凭证；gateway 在 allow 决策后由 CDP 换取/解析凭证并注入请求头（默认 overwrite，可选 placeholder + 有界占位规则）。
- 凭证从不进入控制面快照以外的持久化位置（gateway 内存-only）、不进日志/审计/指标/错误消息（`secrecy`/`zeroize`）。
- 发送方约束（见第 5 点）是在 Model A 内增强 token 本身的抗重放能力，不改变“沙箱不持有凭证”。

### 3. PDP 与 CDP 严格分离

- `aegress-policy`（PDP）只接收验证后的身份与请求元数据，输出 `Decision { effect, rule, credential_requirements }`；类型系统中没有任何 secret/token 值类型，不依赖 `aegress-credential`。
- `aegress-credential`（CDP）只接收已批准的 `CredentialRequirement`，执行预注册/换取/刷新/缓存/注入，输出 `HeaderMutation` 与可选 `UpstreamTlsProfile`；不做 allow/deny 判断。
- Snapshot 在反序列化时拆为 `PolicyBundle` 与 `CredentialBundle`；未来可将 CDP 拆为独立 mTLS 服务而不改变接口。

### 4. Provider / Set / RuleSet / EgressPolicy 四层模型与刷新单写者

- `CredentialProvider`（怎么取）→ `CredentialSet`（一组 header 注入绑定，禁止 Host/Content-Length/Cookie 等危险头）→ `CredentialRuleSet`（精确 host + 默认 https + 段边界 pathPrefix + methods，可复用）→ `EgressPolicy` 的 allow 规则通过 `credentialRuleSets` 引用。
- 凭证规则**只收窄注入范围**：其 host 必须被同一 `EgressPolicy` 的 allow 规则覆盖，否则编译期 `Invalid`；不得单独授予出口权限。
- Provider 类型（原生 Rust 实现，无 WASM/脚本）：`staticSecret`、`oauth2ClientCredentials`、`oauth2TokenExchange`（RFC 8693）、`jwtBearer`（RFC 7523）、`oauth2RefreshToken`（SSO 预注册）、实验性 `workloadAuthorizationGrant`（WAG 两段式）。clientAuth：`clientSecretBasic`/`clientSecretPost`/`privateKeyJwt`/`none`。
- 动态换取在 Rust CDP 内完成并按身份/受众隔离缓存（singleflight、有界 LRU+TTL、熔断、负缓存）；`oauth2RefreshToken` 由 **Go 控制面 leader 单写者**刷新（refresh token 轮换不能并发），用 Secret `resourceVersion` 乐观锁回写，只把当前 access token 推入快照。接受并文档化“刷新成功但回写失败”的固有窗口，以 `ReauthRequired` 条件提示人工重新授权；交互式按用户 SSO 留待 Phase 2 `aegress-broker`。

### 5. 可选发送方约束（DPoP / mTLS 绑定令牌）

- 新增 provider 可选字段 `senderConstraint.mode: none | dpop | mtls`，**默认 `none`**；只有上游明确支持时启用；作为原生 Cargo feature（`sender-constraint`）随版本提供，v1alpha1 预留 schema，未启用的构建把非 `none` Provider 标为 `Invalid`（实现安排在 Phase 1.5）。
- **DPoP（RFC 9449）**：CDP 内存持有证明私钥；换取 token 时附 `DPoP` proof（可带 `dpop_jkt`）并校验 `token_type=DPoP`；访问上游时每请求生成新 proof（`htm`/`htu`/`iat`/`jti`/`ath`），以 `Authorization: DPoP <token>` + `DPoP: <proof>` 发送；支持 `use_dpop_nonce` 一次重试与有界 nonce 缓存；密钥轮换由快照版本驱动缓存失效。
- **mTLS 绑定令牌（RFC 8705）**：CDP 使用 Secret 中的客户端证书/私钥与上游进行 mTLS（token endpoint 与资源请求）；上游连接池按 `senderConstraintProfile`（证书 SHA-256 等指纹）隔离；仅适用于 gateway 终止客户端 TLS 后重新发起上游 TLS 的 MITM 路径；`passthrough` 不适用。
- **适用范围**：`oauth2ClientCredentials`、`oauth2TokenExchange`、`jwtBearer`（以及实验性 WAG 的受限支持）。`oauth2RefreshToken` 与 `staticSecret` 配置非 `none` 时标 `Invalid`（前者因刷新单写者在 Go 控制面、证明密钥不能离开 CDP；后者无 token 绑定语义；纯传输 mTLS 归上游 TLS profile）。
- **强制语义**：证明密钥/证书只存在 CDP 内存（经 mTLS 快照下发、never logged）；token 缓存 key 纳入约束模式与密钥/证书指纹；启用后任何失败（期望 `token_type` 不符、proof/TLS 失败、密钥缺失/过期）一律 **fail-closed**，绝不降级为普通 Bearer 或无客户端证书；错误映射 502/503；指标 `aegress_sender_constraint_total{provider,mode,result}`。
- 该能力是“可选增强”，Aegress 的核心价值不依赖 DPoP/mTLS。

## 理由

- **凭证不进沙箱**是应对 prompt injection 与沙箱不可信代码最直接有效的边界；Model A 能覆盖绝大多数只接受 bearer/API key 的 SaaS，而 Model B 需要目标服务配合。
- **PDP/CDP 分离**让策略引擎保持纯函数、可 fuzz/可穷举测试，使凭证处理成为独立的、审计更集中的最小模块，并为未来拆分独立服务留出边界。
- **本地验签 + 快照 JWKS** 消除逐请求控制面/IdP 调用，支撑高吞吐与低延迟；短 TTL + 受众绑定 + redirector 独占卷弥补 stateless JWT 的吊销延迟。
- **四层模型 + allow 覆盖校验**同时满足“凭证规则可复用”和“凭证不能被用来放宽出口权限”的安全要求。
- **单写者 refresh** 是 refresh token rotation 语义下的必要条件；把 refresh token 留在控制面（而非 gateway）减少数据面被攻破时的长期凭证暴露面。
- **发送方约束默认关闭**尊重上游生态现状（多数 SaaS 不支持）；以原生模块实现可维持无动态插件与有界可测试的稳定性；核心设计（CDP 持有证明秘密、逐请求 proof、fail-closed、缓存键隔离）在默认关闭时零成本、零风险。

## 后果

- 正面：沙箱无真实凭证；凭证注入范围精确可审计；多种企业认证流程原生支持；发送方约束可在需要时开启而不改变策略模型；PDP 可被独立验证。
- 负面/约束：
  - gateway 内存持有所有可见 provider 凭证/证明密钥（v1 快照全量广播），成为高价值目标；需配合最小镜像、内存-only、NetworkPolicy、短 TTL、审计与后续分片（设计 05 T6）。
  - 每个受保护请求多一跳（沙箱 → gateway → 上游）；HTTP/2 复用、连接池、无 body 处理降低开销。
  - `oauth2RefreshToken` 的可用性受 IdP 轮换语义影响，存在需人工重新授权的边缘场景；按用户交互式 SSO 不在 v1。
  - `workloadAuthorizationGrant` 依赖早期 IETF 草案，标记实验性；`senderConstraint` 在 Phase 1.5 前仅 schema 预留。
  - `senderConstraint` 与 `passthrough` 互斥于同一上游路径；mTLS 约束的自动证书申领需 Phase 2 评估。

## 考虑过的备选方案

| 方案 | 不采纳原因 |
| --- | --- |
| Model B：broker 铸造短期凭证交给 Agent 直连上游 | 绝大多数上游不支持发送方约束/短期凭证，短期 bearer 被窃取仍可重放；网关失去逐请求 L7 控制与审计 |
| Model C：凭证包装 + 延迟吊销 | 吊销有延迟且需上游配合；不解决持有即泄露问题 |
| 网关直接把 K8s Secret 注入请求头（不换取） | 长期凭证进入 gateway 内存但不轮换；无法使用 RFC 8693/7523/refresh 等企业认证方式 |
| 每个 gateway 自行刷新 refresh token | 多副本并发刷新导致 refresh token 轮换互相作废；无法保证顺序 |
| 默认强制 DPoP/mTLS | 目标 SaaS 支持率低，无法普遍部署；只在可用环境按 provider 开启 |
| 证明密钥/客户端证书放 Go 控制面代签 DPoP proof | 网络与内存暴露面增大；违背“证明秘密只在 CDP 内存”；DPoP 需按请求低延迟生成 |
| 将凭证交给独立外部服务（如 Vault/agent proxy）作为 v1 唯一路径 | 增加部署依赖与故障域；v1 原生 CDP 满足核心需求，外部化留作 Phase 2 演进 |
| 让 inbound 用户 token 直接做下游凭证 | token 受众/生命周期不可控，可能跨资源重放；v1 仅 workload identity 换取，OBO 需显式 Phase 1.5 设计 |

## 参考

- [设计 01：域内身份验签与凭证经纪](../design/01-identity-and-credentials.md)
- [设计 02 §4：凭证规则集与 EgressPolicy 的关联](../design/02-policy-model.md)
- [调研：参考项目与标准](../research/01-landscape.md)
- RFC 8693 Token Exchange、RFC 7523 JWT Bearer、RFC 8705 mTLS / Certificate-Bound Tokens、RFC 9449 DPoP、RFC 8707 Resource Indicators
