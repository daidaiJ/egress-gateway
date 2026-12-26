# 设计 01：域内身份验签与凭证经纪

> 状态：Draft for review。相关：[总体架构](00-overview.md)、[L7 策略模型](02-policy-model.md)、[Rust 数据面](03-data-plane.md)、[Go 控制面](04-control-plane-and-cilium.md)。

## 1. 域内身份（Workload Identity）

### 1.1 目标

- 负载只携带**短期、受众绑定、可离线验签**的域内身份凭证；该凭证不能直接访问 Kubernetes API 或下游 SaaS。
- Gateway 对每个连接本地验签，**不逐请求访问控制面、API Server 或 IdP**。
- 不强制引入 SPIRE：默认用 Kubernetes 原生能力即可工作；已部署 SPIRE / 企业 OIDC 的集群可无缝切换。
- 身份是策略选择与凭证换取的唯一依据；请求里的任何 header（`X-User`、`X-Forwarded-*`、Host 等）都不能改变身份。

### 1.2 支持的域内身份类型

| 类型 | 来源 | `sub` 形态 | 说明 |
| --- | --- | --- | --- |
| **Kubernetes Bound ServiceAccount Token（默认）** | Webhook 注入的 projected volume（`serviceAccountToken`），只挂载到 redirector 容器 | `system:serviceaccount:<ns>:<sa>` | 受众可配置（默认 `aegress`；也可设置为下游 IdP 接受的值以便直接做 RFC 8693 `subject_token`）；`exp` 短（建议 10–30 分钟，由 kubelet 自动轮换） |
| SPIFFE JWT-SVID（可选） | SPIRE Agent Workload API 或 projected token 替代 | `spiffe://<trust-domain>/...` | 用 JWT-SVID 的 `aud` 绑定 gateway 受众；由 snapshot 中的 SPIFFE trust bundle/JWKS 验签 |
| 企业 OIDC JWT（可选） | 外部 IdP 签发给负载的身份 token | issuer 自定义 | 适用于已有企业 SSO workload identity 的平台；由 `IdentityProvider` 配置映射规则（issuer、audience、JWKS、subject 前缀 → namespace/SA 等属性） |

> 术语：下文把通过验签并映射后的结果称为 **WorkloadIdentity**。它至少包含 `namespace`、`serviceAccount`、`subject`、`issuer`、`audience`，可附带 `pod` 级别的审计属性（若 token 含 `kubernetes.io` 绑定声明），但 v1 的策略选择只使用 `namespace + serviceAccount`（及可选 SPIFFE/claim 前缀），避免信任未经签名的 Pod 标签。

> 沙箱场景含义：每个 Agent 沙箱 Pod 通过 projected SA token 获得独立、短 TTL、受众绑定的身份；沙箱 runtime 只需在 Pod 模板中设置 `aegress.io/inject: "true"`（或通过其默认 ServiceAccount 选择 `EgressPolicy`），无需为每个沙箱签发长期密钥或接入 SPIRE。

### 1.3 身份凭证的注入与隔离

Webhook 在注入的 Pod 中增加：

```yaml
volumes:
  - name: aegress-identity
    projected:
      sources:
        - serviceAccountToken:
            audience: aegress          # 可配置；如果 IdP 直接接受 K8s token，可设为 IdP 受众
            expirationSeconds: 1800    # 可配置（K8s 下限 600）
            path: token
```

该卷**只挂载到 redirector 容器**（以及需要时给 `aegress-init` 不需要）。应用容器没有该卷的挂载点，因此：

- Agent 代码 / 被 prompt injection 操纵的工具无法读取身份 token；
- 即使通过 `/proc` 等 pod 内其他方式泄漏，token 的 audience 不是 API Server，且 TTL 短；gateway 还校验 `aud`/`iss`/`exp`；
- redirector 与 gateway 之间是 TLS 服务端认证（gateway 服务证书由 Control CA 签发，redirector 用挂载的 Control CA 公钥校验 ServerName），token 仅在 TLS 通道内通过 PROXY v2 TLV `0xE0` 传输；v1 隧道不做 client-cert mTLS。

> 兼容性说明：在 `classic-sidecar` 模式（非 native sidecar）下，redirector 仍是独立容器，projected 卷同样只挂载给它，隔离属性不变；差异仅在用户 init container 运行阶段尚未安装 iptables。

### 1.4 本地验签设计（Rust gateway）

**密钥来源**：Go 控制面（leader）负责发现/拉取 JWKS 并随版本化快照经 gRPC watch 推送；gateway 不直接访问 API Server 或 IdP 元数据端点：

- Kubernetes：从 API Server 的 OIDC 发现文档/JWKS 端点拉取（如 `https://kubernetes.default.svc/openid/v1/jwks`，可用 `--kubernetes-issuer` / `--kubernetes-jwks-url` 覆盖）；issuer 需与 token `iss` 一致。
- SPIFFE：从 SPIFFE bundle endpoint 或 SPIRE OIDC discovery 拉取 JWT authority JWKS。
- 企业 OIDC：按 `IdentityProvider` 资源配置 issuer/JWKS URL 拉取。
- 控制面定期刷新并在 JWKS `kid` 变化时生成新快照推送；gateway 验签遇到未知 `kid` 时可以触发一次限频的刷新请求（经快照流状态上报），但不阻塞请求。

**校验规则**：

1. 解析 compact JWS，限制 token 总长度（例如 16 KiB），拒绝嵌套 JWE 与 `crit` 未知扩展。
2. 算法白名单：默认仅 `RS256`、`ES256`、`PS256`（按 IdentityProvider 配置）；**拒绝 `none`、拒绝 HS\***（避免公钥当 HMAC secret 的算法混淆）。
3. 用快照内 `kid` 对应公钥验签；`kid` 未知 → 拒绝并触发限频刷新，不尝试所有 key 的暴力遍历。
4. 校验 `iss` 在配置列表、`aud` 包含配置受众（支持字符串或数组）、`exp` 未过期、`nbf` 不在未来（允许 ≤30s 时钟偏差）、`iat` 不早于合理窗口（防重放窗口，可选）。
5. `sub` 映射：Kubernetes 类型要求 `system:serviceaccount:<ns>:<sa>` 格式并解析出 ns/sa；SPIFFE 类型要求 `spiffe://` 前缀并按 `IdentityProvider.trustDomain` 匹配；其他类型按 `IdentityProvider.subjectPrefix` + JSON 路径映射。
6. 绑定声明（如 `kubernetes.io.pod.name` / `pod.uid`）只用于审计和日志，不用于策略选择（避免把 token 内可缺省字段当作授权依据）。
7. 校验失败一律拒绝并记审计事件（原因细分：`expired`、`bad_signature`、`bad_audience`、`unknown_issuer`、`bad_subject`、`malformed`），不向客户端泄漏具体校验细节。

**关于吊销**：stateless JWT 在过期前无法即时吊销。缓解措施：短 TTL（建议 ≤30 分钟）+ projected token 由 kubelet 轮换 + sidecar 退出后 Pod 无法产生新连接 + Cilium 隔离。高保障部署可选启用 **在线 TokenReview 模式**：gateway 经控制面（或直接 API Server）对首次出现的 token 哈希做 TokenReview，结果缓存 ≤30 秒，仅在缓存未命中时产生额外延迟；该模式默认关闭并在文档中说明延迟/可用性权衡。

**关于受众与 Token Exchange**：RFC 8693 的 `subject_token` 通常要求被 IdP 接受的受众。部署方有两种配置方式：

- 将 projected token 的 audience 配置为 IdP 接受的受众（gateway 的 `IdentityProvider.audiences` 同步配置该值）；
- 或使用 `subjectToken.source: workloadIdentity`（默认），由 IdP 侧信任集群 OIDC issuer/JWKS（WAG/Vault/Auth0/Keycloak 等均支持）；对于 WAG，第一段 RFC 8693 交换的 `subject_token` 就是该 K8s token、`audience` 是 WIP。

### 1.5 Gateway 与控制面之间的身份

- **Gateway 启动注册**：
  1. Pod 启动时，Rust gateway 生成两个 ECDSA P-256 密钥对（进程内、不落盘）：`serving-key` 与 `mitm-key`；
  2. 用 Helm 生成的 bootstrap token（挂载 Secret）向 controller 发起 TLS 上的 `Enroll` 请求（TLS 校验 Control CA；Control CA 公钥由 ConfigMap `aegress-trust` 提供，gateway init 容器等待其出现）；
  3. 提交两个 CSR：服务证书（SAN 含 `aegress-gateway`、`aegress-gateway.<ns>`、`aegress-gateway.<ns>.svc`、`aegress-gateway.<ns>.svc.cluster.local`；EKU ServerAuth）与 **MITM 中间 CA 证书**（`IsCA=true`、`pathLen=0`、EKU CertSign，URI SAN 标识 gateway 实例；私钥不离开 gateway）；
  4. Controller 校验 bootstrap token 后由 **Control CA** 签发服务证书、由 **Workload CA** 签发每个 gateway 专属的中间 CA 证书（TTL 默认 24h，gateway 在 2/3 生命周期前通过同一流续签），并返回 Control CA / Workload Root CA 信任包；
  5. 之后 gateway 以 mTLS（服务证书作客户端证书 + 服务端校验）建立 gRPC 双向流 `WatchSnapshots`，订阅并接收控制面流式推送的版本化快照（策略、JWKS、凭证配置、证书）；数据面不直接 watch Kubernetes API，也不逐请求回调控制面。
- 控制面即使用 Webhook 的服务证书也由 Control CA 签发，controller 启动时把 Control CA 公钥写入 `aegress-trust` ConfigMap 并 patch `MutatingWebhookConfiguration.caBundle`。

### 1.6 身份 → 策略选择

`EgressPolicy.spec.selector` 在 v1 以 `serviceAccounts` 为主（命名空间由策略自身 `metadata.namespace` 限定）；Cluster 级基线策略（Phase 2）可扩展 `namespaces` / `matchLabels`。选择逻辑：

```text
policies = [p for p in snapshot.policies
            if p.namespace == identity.namespace
            and (p.selector.serviceAccounts contains identity.serviceAccount or contains "*")]
```

- 选中的策略全部生效（allow 叠加、deny 覆盖，见设计 02）。
- 没有任何策略选中 → 该身份的所有请求默认拒绝（`no_policy`），绝不放行。
- 之后新增/删除策略会经快照即时生效，无需重启 Pod 或重新签发身份。

## 2. 凭证经纪（Credential Brokerage）

### 2.1 设计立场

采用 CB4A 的 **Model A：Proxy Gateway** 作为默认与唯一 v1 模式：Agent 永远拿不到真实凭证；Aegress 在允许请求后换取并注入凭证。理由：

- 绝大多数 SaaS API 只接受长期 bearer token/API key，不支持 sender-constrained token；Model B 需要目标服务配合，无法普遍适用；
- 凭证只要进入 Agent 进程内存，就处在随时可能被 prompt injection / 工具输出 / 日志泄漏的位置；
- Model A 同时让我们能做逐请求 L7 策略、审计与响应处理。

对应的代价（由设计正面处理）：

| 代价 | 应对 |
| --- | --- |
| 每个请求多一跳（Pod → gateway → upstream） | TLS 会话复用、HTTP/2 多路复用、gateway 无状态水平扩展、DaemonSet 模式同节点低延迟 |
| gateway 成为高价值目标 | PDP/CDP 代码与数据分离；凭证不落盘、不进日志；最小镜像（distroless/静态）、只读根文件系统、非 root、drop all caps（gateway 本身不需要任何 Linux capability）；NetworkPolicy 限制入站；控制面→gateway 快照走 mTLS |
| 多副本刷新 token 冲突 | 只有无状态/可按身份独立换取的 flow 在 gateway 侧执行；refresh token 轮换由控制面单写者完成（见 2.5） |
| 交互式 SSO 无法无感完成 | 拆分为显式 Phase 2 `aegress-broker`，不在 v1 中用不安全的 refresh token 落盘方式凑合 |

**PDP/CDP 分离在代码中的落地**：

- `aegress-policy` crate：只包含策略、matcher、身份 claim、`Decision { effect, rule, credential_requirements }`，**不依赖 `aegress-credential`**，类型系统中没有 secret/token 值类型。
- `aegress-credential` crate：接收 `CredentialRequirement { provider_id, subject_identity, binding }`，返回可注入的 header 操作；不做 allow/deny 决策；不打印凭证；内部类型实现 `Zeroize`/`Debug` 脱敏。
- Snapshot 在反序列化时就分成 `PolicySnapshot` 与 `CredentialSnapshot` 两份，减少误用路径。未来可将 CDP 拆为独立服务（gRPC over mTLS），接口保持不变。

### 2.2 凭证提供器（CredentialProvider）类型

| 类型 | 类别 | 换取方式 | 是否刷新 | v1 执行位置 |
| --- | --- | --- | --- | --- |
| `staticSecret` | 预先注册 | 直接读取 Secret key 的值 | 否（Secret 更新经快照热生效） | Rust CDP（值由控制面下发） |
| `oauth2ClientCredentials` | 动态申领 | OAuth2 `grant_type=client_credentials`；支持 `audience`、RFC 8707 `resource`、`scope` | 过期前主动刷新 | Rust CDP（缓存可跨 workload 共享，key 不含身份） |
| `oauth2TokenExchange` | 动态申领 | RFC 8693：`subject_token`=校验后的域内身份 JWT（或透传的原始工作负载 token），可选 `actor_token`；`audience`/`resource`/`scope`/`requested_token_type` | 过期前刷新（重新执行交换） | Rust CDP（缓存必须按身份隔离） |
| `jwtBearer` | 动态申领 | RFC 7523：gateway 用私钥签发 client assertion / authorization grant，向 token endpoint 换取 access token（如 Google Service Account、企业 IdP 联邦） | 过期前刷新 | Rust CDP |
| `oauth2RefreshToken` | 预先注册（SSO） | 用预注册 refresh token 走 `grant_type=refresh_token`；refresh token 往往一次性轮换 | 由控制面统一刷新、回写轮换后的 refresh token，向 gateway 推送当前 access token | **Go 控制面** Refresh Lifecycle Manager |
| `workloadAuthorizationGrant`（实验） | 动态申领（两段） | 第一段 RFC 8693 向 WIP 换 WAG（`requested_token_type=urn:ietf:params:oauth:token-type:wag`），第二段 RFC 7523 `jwt-bearer` + `resource` 向资源 AS 换 access token | 过期前按两段重新申领；WAG 只展示一次 | Rust CDP（标记 experimental） |
| 委托式用户 OAuth（Phase 2） | 动态申领（需用户同意） | Authorization Code + PKCE / Device Authorization（RFC 8628），可选 ID-JAG / 跨应用访问 | refresh token 加密存储，broker 刷新 | `aegress-broker` + 加密存储（KMS 信封加密） |
| 云 STS Connector（Phase 2） | 动态申领 | AWS AssumeRoleWithWebIdentity / GCP Workload Identity Federation / Azure Federated Credential；等价于 `jwtBearer`/`tokenExchange` 的特化 | 同左 | Rust CDP（编译期内置 connector） |

> 所有 provider 实现都是**编译进二进制的 Rust 模块**，通过内部 trait 扩展；**不支持** WASM/脚本自定义 provider。新增企业协议需要发版，这是稳定性的有意取舍。所有由 Rust CDP 执行的 provider 可选声明 `senderConstraint`（`none|dpop|mtls`，默认 `none`），详见 §2.8；`oauth2RefreshToken` 由控制面单写者刷新，v1 不支持叠加发送方约束。

**客户端认证方式（gateway 对 IdP）**：`clientSecretBasic`、`clientSecretPost`、`privateKeyJwt`（RFC 7523 client assertion，推荐）、`none`（公有客户端或 WAG 场景）。每个 provider 独立配置，凭证值来自同 namespace 的 Kubernetes Secret（必须带 `aegress.io/credential=true` 标签，只能被同一 namespace 的 `CredentialProvider` 引用）。

**Secret 字段约定**：

- `staticSecret`：`secretRef.name/key` → 单个字符串；
- `oauth2ClientCredentials` / `oauth2TokenExchange`：`clientAuth.secretRef`（client secret）或 `clientAuth.privateKeySecretRef`（PEM 私钥，用于 `privateKeyJwt`）；
- `jwtBearer`：`assertion.privateKeySecretRef`（PEM 私钥）+ `issuer`/`subject`（`sub` 可含模板变量如 `{namespace}`、`{serviceAccount}`，仅支持白名单变量替换，不是通用模板语言）；
- `oauth2RefreshToken`：`refreshTokenSecretRef`（key 指向 refresh token，控制面回写轮换值）、`clientAuth`；
- 可选 `tls.caSecretRef` 指定 token endpoint 的自定义 CA。

### 2.3 三条核心流程

#### A. RFC 8693 Token Exchange（Agent 作为自身身份换取下游凭证）

```text
POST /oauth2/token  (IdP token endpoint, TLS)
Content-Type: application/x-www-form-urlencoded
Authorization: Basic <gateway client credentials>   (或 private_key_jwt)

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<verified workload identity JWT>
&subject_token_type=urn:ietf:params:oauth:token-type:jwt
&requested_token_type=urn:ietf:params:oauth:token-type:access_token
&audience=https://api.openai.com
&resource=https://api.openai.com          (RFC 8707，若 IdP 支持)
&scope=...
```

- 不使用 `actor_token` 时是 impersonation（换取结果代表 Agent 自身）；需要委托语义时提供 `actor_token`（例如 gateway 的 client assertion 或上游用户 token）并显式配置 `delegation: true`。v1 默认只做 impersonation；`actor_token` 作为 provider 可选项，文档提示需 IdP 支持。
- 校验响应：`issued_token_type` 必须为 access_token（或 provider 配置允许的类型）；`access_token` 非空；读取 `expires_in`（缺失时回退到 `maxTtl` 并记录 warning）；缓存 key 含 subject token 的 SHA-256 摘要（避免同一 SA 轮换 token 后复用旧缓存？实际 key 为 `identity + subject 指纹 + audience/resource/scope`，轮换时旧缓存自然过期）。
- 错误映射：IdP 返回 400/401（subject token 被拒）→ 记录原因并返回 `403 credential_exchange_rejected` 或 `502 downstream_credential_error`（不把 IdP 错误体透传给 Agent，避免泄漏配置）；网络错误/超时 → `503 credential_unavailable`；若已有旧 token 未过期，可在刷新失败时短暂继续使用未过期 token（直到其过期，不超 `maxStale`，默认 0 即不宽限——安全优先）。

#### B. Workload Authorization Grant（实验，两段式）

```text
Leg 1: POST <WIP token endpoint>
  grant_type=urn:ietf:params:oauth:grant-type:token-exchange
  subject_token=<workload identity JWT>
  subject_token_type=urn:ietf:params:oauth:token-type:jwt
  requested_token_type=urn:ietf:params:oauth:token-type:wag
  audience=<resource authorization server issuer>
  scope=<scopes asserted in WAG>
  (clientAuth 可选；WIP 拒绝 → 403/400 类错误)

Leg 2: POST <resource authorization server token endpoint>
  grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
  assertion=<WAG JWT>
  resource=<RFC 8707 resource>
  (通常无 clientAuth；AS 拒绝 → 502)
```

- 缓存 access token 的 key 为 `(provider, identity, subject token 摘要, resource/scope)`，且**永不超过** subject token 的 `exp`；WAG 本身只使用一次、不缓存（或仅在一次换取内短存）。
- 该 provider 标记 `experimental: true`，草案仍在早期阶段（`draft-carleton-workload-authz-grant-02`），WIP/AS 端点、clientAuth、错误码按草案与 agentgateway 实践对齐，后续可能调整。

#### C. SSO 预注册 Refresh Token（控制面单写者轮换）

```text
[Out-of-band] 用户/管理员在浏览器完成 SSO 登录（auth code+PKCE 或 device flow），
              把 refresh token 写入 Kubernetes Secret（aegress.io/credential=true）。
              （这是运维前置步骤；Aegress v1 不提供浏览器交互。）

Go 控制面 Refresh Lifecycle Manager（leader 选举保证单写者）:
  loop:
    读取 provider 与 refresh token Secret
    在 access token 到期前 refreshSkew（如 2 分钟）调用 token endpoint (grant_type=refresh_token)
    若响应返回新的 refresh_token：用 resourceVersion 乐观锁回写 Secret（轮换）
    将新 access_token + 过期时间推入 Gateway Snapshot（仅当前生效值，不推 refresh token）
Rust gateway:
  仅从快照拿到 access token 值并注入；不接触 refresh token；不需要访问 IdP 的 refresh 权限
```

- 单写者原因：多数 IdP（Entra ID、Okta 等）启用 refresh token 轮换后，旧 refresh token 在首次使用后失效；多副本并发刷新会导致互相踢掉，最终整个 provider 失效。
- 控制面多副本 hot standby 时，只有 leader 执行刷新；leader 切换后新 leader 从 Secret 读取最新值。若回写 Secret 失败，则下次刷新会失败并上报 `RefreshFailed` 条件（不继续使用已失效的 refresh token 循环重试）。
- 如果需要更短的 token 延迟或 per-user 委托，走 Phase 2 `aegress-broker`，不要绕过单写者约束。

### 2.4 凭证缓存与刷新语义（Rust CDP）

**缓存键**：

| Provider 类型 | 缓存键 | 是否跨身份共享 |
| --- | --- | --- |
| `staticSecret` | `(provider, key 版本)` | 值本身来自快照，不入 token cache（版本变化直接替换） |
| `oauth2ClientCredentials` | `(provider, audience/resource/scopes)` | 是（token 代表 gateway 客户端，不是某个 Agent） |
| `oauth2TokenExchange` | `(provider, identityKey, subjectTokenFingerprint, audience/resource/scopes)` | **否，严格按身份隔离** |
| `jwtBearer` | `(provider, resolvedSubject, audience/resource/scopes)` | 若 `sub` 含身份变量则按身份隔离；否则同 client credentials |
| `workloadAuthorizationGrant` | 同 token exchange + resource/scope | **否** |
| `oauth2RefreshToken` | 由控制面维护并随快照下发 | 否（值属于预注册用户/客户端） |

**TTL 与刷新**：

- 条目 `refreshAt = now + (exp - now) * refreshRatio`（默认 `refreshRatio=0.8`）且不晚于 `exp - refreshSkew`；`refreshSkew` 默认 30s（可配 1m）。
- 对 `oauth2TokenExchange` / WAG：有效 TTL 同时受 subject token 的剩余 TTL 约束，绝不复用超过 subject token `exp` 的条目。
- 单个缓存条目的 TTL 上限 `maxTtl`（默认 5 分钟，最大 1 小时；provider 可覆盖但不得超过 refresh token 生命周期策略）。
- **singleflight**：同 key 并发 miss/refresh 只发起一次对 IdP 的请求，其余等待者等待结果或超时；不同 key 不互相阻塞（每 key 独立状态机）。
- **有界**：全局 token cache 条目上限（如 50,000）与每 provider 上限、总内存估算上限；LRU + TTL 淘汰；清理任务后台定期运行并暴露 `cache_entries` 指标。禁止以任意 `identity × provider × scope` 无上限增长。
- **负缓存**：IdP 4xx 结果按 `(provider, identity, errorClass)` 短时缓存（默认 5s，上限 30s），避免被拒绝的请求打爆 IdP；5xx/超时不缓存或仅 1s。
- **熔断与限流**：每 provider 独立 timeout（connect 2s / 总 5s 可配）、并发上限（如 256）、令牌桶；连续失败触发熔断（半开探测），熔断期间快速 fail-closed 返回 `503 credential_unavailable`，不影响其他 provider 与策略匹配。

**上游 401 的处理（防止重放风险）**：

- 仅当请求可安全重放（无 body，或 body 已在 1 MiB 限额内缓冲且已通过 L7 检查）时，丢弃缓存条目、重新换取一次并重试一次；仍失败则返回上游响应。
- 非重放请求（大 body/流式上传）不自动重试，原样返回 401；下一次请求自然使用刷新后的 token。
- 防止“401 循环”：每请求最多刷新重试一次，且对同一 key 的强制刷新有最小间隔（如 1s）。

**内存安全**：

- token、client secret、refresh material 使用 `secrecy::SecretString` / `zeroize`；`Debug` 输出为 `[REDACTED]`；不写日志、不进错误消息、不进审计事件、不进指标 label；进程禁用 core dump（通过容器安全上下文/ulimit，镜像文档说明）；不落盘。
- 快照中的凭证段在经过 mTLS 传输后仅在内存保存；gateway 重启即清空（静态值重新拉取，动态 token 重新换取）。

### 2.5 注入语义

由 `CredentialSet.spec.credentials[].inject` 决定：

| 字段 | 说明 |
| --- | --- |
| `type` | v1：`header`（覆盖 Authorization Bearer、X-API-Key 等常见 header 注入）。`basic` / `query` 暂不支持（query 会进入 URL/日志/浏览器历史，默认禁止） |
| `name` | 目标请求头名；校验 RFC 7230 token 字符；拒绝 `Host`、`Content-Length`、`Transfer-Encoding`、`Connection`、`Keep-Alive`、`Proxy-Authorization`、`Proxy-Authenticate`、`Upgrade`、`TE`、`Trailer`、`Cookie`、`Set-Cookie`（以及以 `X-Aegress-` 开头的内部头） |
| `prefix` | 字面量前缀，如 `Bearer `（含空格）或 `token `；不进行模板渲染 |
| `mode` | `overwrite`（默认）：在请求匹配允许后，删除客户端传入的同名 header（所有大小写变体与重复值），设置为 `prefix + credential`；`placeholder`：仅当客户端传入的 header 值等于 `prefix + placeholder` 时替换，否则不改动也不添加（若允许规则 `requireCredentials: true`，未匹配占位符由规则层决定是否拒绝） |
| `placeholder` | `placeholder` 模式必填，非空、不得与真实凭证等长；例如 `aegress:openai`（客户端发送 `Authorization: Bearer aegress:openai`） |

**安全约束**：

1. **精确域名**：`CredentialRuleSet` 的 `match.host` 必须是精确 DNS 名（无通配符），并且必须被同一 `EgressPolicy` 中某条 allow 规则覆盖；否则编译失败（策略 `Invalid`，不生效）。
2. **默认仅 HTTPS**：`scheme` 默认 `https`，凭证注入只在 TLS 已终止（或客户端明文 HTTP 明确允许 `allowInsecure: true`）时发生；对 `http` 凭证规则需显式 `allowInsecure: true` 并记录审计 warning。
3. **多凭证组合**：一个 `CredentialSet` 可以包含多个不同 header 的凭证（如 `Authorization` + `X-Tenant`）；同一 header 在同一 `CredentialSet` 内只能出现一次。多个匹配的 credential rule 合并后若同一 header 冲突（不同 provider 或不同 prefix），编译期标记冲突、运行时 fail-closed（503 `credential_conflict`）。
4. **禁止跨域泄漏**：凭证注入只发生在上游连接确实指向已匹配的 `host`（HTTP Host 规范化后与规则精确相等）且 TLS 上游 SNI 一致时；不跟随重定向（网关不实现自动 redirect 跟随）；不向上游转发原始 `Proxy-Authorization`、`X-Aegress-*`；请求路径在匹配前规范化（见设计 02）。
5. **占位符不泄漏**：placeholder 模式未替换的占位值可以被转发（无敏感信息），但不会附带真实凭证；overwrite 模式下客户端自带的伪造值一定会被删除并替换。

### 2.6 CRD 草案：CredentialProvider / CredentialSet / CredentialRuleSet

> 以下为 API 草案（`aegress.io/v1alpha1`），字段在实现前可能微调；完整示例见 [设计 02](02-policy-model.md)。

#### CredentialProvider

```yaml
apiVersion: aegress.io/v1alpha1
kind: CredentialProvider
metadata:
  name: openai-exchange
  namespace: team-a
spec:
  type: oauth2TokenExchange
  tokenEndpoint:
    url: https://idp.example.com/oauth2/token
    # caSecretRef: {name: idp-ca, key: ca.crt}   # 可选自定义 CA
  clientAuth:
    method: privateKeyJwt                # clientSecretBasic | clientSecretPost | privateKeyJwt | none
    clientId: aegress-gateway
    privateKeySecretRef: {name: aegress-gateway-client-key, key: private-key.pem}
    # secretRef: {name: aegress-gateway-client-secret, key: client-secret}  # 与 method 匹配
  tokenExchange:
    subjectToken:
      source: workloadIdentity           # workloadIdentity（已验签的域内 JWT）
      tokenType: urn:ietf:params:oauth:token-type:jwt
    requestedTokenType: urn:ietf:params:oauth:token-type:access_token
    audience: https://api.openai.com
    resources: ["https://api.openai.com"]      # RFC 8707，可选
    scopes: ["api.read", "api.write"]
    # delegation: false                       # 为 true 时允许 actorToken（Phase 1.5）
  cache:
    maxTtl: 5m
    refreshSkew: 30s
    maxEntries: 10000
---
apiVersion: aegress.io/v1alpha1
kind: CredentialProvider
metadata:
  name: internal-static-key
  namespace: team-a
spec:
  type: staticSecret
  staticSecret:
    secretRef: {name: internal-api-key, key: token}
---
apiVersion: aegress.io/v1alpha1
kind: CredentialProvider
metadata:
  name: microsoft-graph
  namespace: team-a
spec:
  type: oauth2RefreshToken
  tokenEndpoint:
    url: https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token
  clientAuth:
    method: clientSecretPost
    clientId: <client-id>
    secretRef: {name: graph-oauth-client, key: client-secret}
  refreshToken:
    secretRef: {name: graph-oauth-refresh, key: refresh-token}
    scopes: ["https://graph.microsoft.com/Mail.Read"]
    refreshBefore: 2m
```

- `oauth2ClientCredentials`：`tokenEndpoint` + `clientAuth` + `clientCredentials: {scopes, audience?, resources?}` + `cache`。
- `jwtBearer`：`tokenEndpoint` + `assertion: {issuer, subject, privateKeySecretRef, audience?, lifetime}` + `grant: {scopes, resources?}` + `cache`。
- `workloadAuthorizationGrant`（`experimental: true` 标记）：`workloadIdentityProvider: {tokenUrl, clientAuth?}` + `authorizationServer: {tokenUrl, clientAuth?}` + `audience` + `resources` + `scopes` + `cache`。
- controller 在 provider 状态（或 snapshot error 列表）里报告：Secret 不存在/缺少标签、TLS 配置错误、token endpoint 不可达（由可选探活或首次使用指标暴露；v1 不在控制面主动请求 token endpoint 以免误导）。

#### CredentialSet

```yaml
apiVersion: aegress.io/v1alpha1
kind: CredentialSet
metadata:
  name: openai-prod
  namespace: team-a
spec:
  credentials:
    - name: openai-bearer
      providerRef:
        name: openai-exchange
      inject:
        type: header
        name: Authorization
        prefix: "Bearer "
        mode: overwrite                  # overwrite（默认）| placeholder
        # placeholder: "aegress:openai"  # mode=placeholder 时必填
```

#### CredentialRuleSet

```yaml
apiVersion: aegress.io/v1alpha1
kind: CredentialRuleSet
metadata:
  name: openai-rules
  namespace: team-a
spec:
  rules:
    - name: openai-chat-completions
      match:
        host: api.openai.com             # 精确域名，禁止通配符
        scheme: https                    # 默认 https；http 需 allowInsecure: true
        pathPrefix: /v1                  # 归一化后的段边界前缀；默认 "/"
        methods: [POST]                  # 省略或 ["*"] 表示任意方法
      credentialSets: [openai-prod]
    - name: openai-models-read
      match:
        host: api.openai.com
        pathPrefix: /v1/models
        methods: [GET]
      credentialSets: [openai-prod]
```

**规则匹配与特异性**：

- `pathPrefix` 采用**段边界**语义：`/v1` 匹配 `/v1` 与 `/v1/...`，不匹配 `/v10` 或 `/v1beta`；`/` 匹配全部路径。
- 路径先做规范化：解码合法 `%XX`、折叠 `.`/`..` 段、合并重复 `/`；拒绝 `%2F`/`%5C` 等歧义编码（返回 400/403，避免后端解析差异导致越权）。
- `methods` 大小写不敏感地规范化为大写；省略 = 任意方法。
- 匹配规则：host 精确相等、scheme 相等、路径命中前缀、method 命中列表。
- 多条规则命中时的优先级（仅决定取哪些 `credentialSets`）：`pathPrefix` 最长者优先；若前缀相同，显式 methods 列表优先于省略/`*`；若仍并列且 `credentialSets` 不同 → 编译期判定为歧义（相关策略 Invalid，请求 fail-closed），相同则合并去重。
- 与 allow 规则的关系：`CredentialRuleSet` 只能**收窄**注入范围，绝不能单独授予 egress 权限；请求必须先被 EgressPolicy 的 allow 规则允许；若匹配的 credential rule 的 host 未被该 EgressPolicy 的任何 allow 规则覆盖，则策略编译失败。

### 2.7 关于交互式 SSO 与 Phase 2 `aegress-broker`

企业环境中常见的“SSO”包含两类，需要明确区分：

1. **无人值守联邦**（v1 覆盖）：企业 IdP 信任集群 OIDC / SPIFFE issuer，通过 RFC 8693、RFC 7523、WAG 或 client credentials 为 Agent 签发下游 token；用户不参与单次请求。若需要代表某个用户（On-Behalf-Of），需上游（A2A 调用方/用户会话）把用户令牌传到 gateway 作为 subject/actor token——v1 支持在显式配置下由 inbound token 作为 `subject_token` 的变体（与 workload identity 二选一，需在 `EgressPolicy` 中要求该身份已通过验证），默认关闭。
2. **预授权 Refresh Token**（v1 覆盖，控制面单写者）：管理员/用户在 Aegress 之外完成一次 SSO 同意，把 refresh token 写入 Secret；之后所有使用该 provider 的请求自动注入刷新后的 access token。适合“团队共享一个服务账号/邮箱授权”的场景。
3. **按用户交互式委托**（Phase 2）：每个用户首次访问某个 SaaS 时需要在浏览器完成 OAuth 同意（Authorization Code + PKCE 或 Device Authorization）。这需要：
   - `aegress-broker` 暴露授权启动/回调/设备轮询端点；
   - 按 `(user identity, provider)` 加密存储 access/refresh token（KMS 信封加密：KEK 在 KMS/HSM，DEK 加密数据；broker 单独授权解封）；
   - 网关在缺少用户凭证时返回受控的授权提示（例如 MCP 场景的授权 URL / 403 + `WWW-Authenticate` 语义，具体 UX 待定）；
   - 用户身份来源（A2A/MCP 调用方 JWT）与 token 绑定；
   - 这会把 Aegress 变成持有大量用户 token 的“高价值目标”，因此必须独立部署、独立密钥、单独威胁建模，绝不与 v1 的轻量路径混在一起。

### 2.8 可选发送方约束（DPoP / mTLS 绑定令牌）

> 可选能力，默认关闭（`senderConstraint.mode: none`）。这是编译进二进制的原生 Rust 模块（Cargo feature `sender-constraint`，可随版本启用），不经由 WASM/脚本；未启用该 feature 的构建遇到 `mode != none` 的 Provider 时在编译期标记 `Invalid` 并说明原因。启用后必须严格遵守下列 fail-closed 语义。

**目的**：部分企业上游只接受 **发送方约束（sender-constrained）** 的 access token，用于防止 token 被盗后被其他客户端重放：

- **DPoP（RFC 9449）**：token 通过 `cnf.jkt` 绑定到客户端证明密钥（JWK thumbprint）；客户端在每个受保护资源请求中附带新的 DPoP proof JWT，并用 `Authorization: DPoP <token>` 出示令牌。
- **mTLS 绑定令牌（RFC 8705）**：token 通过 `cnf["x5t#S256"]` 绑定到客户端证书；客户端必须以该证书与上游完成 mTLS 握手。

Aegress 采用 Model A（Proxy Gateway），gateway 本身就是请求发送方：由 **CDP** 持有证明密钥/客户端证书并产生证明，PDP 与沙箱负载不接触任何密钥。只有在上游明确支持该约束时才启用；未启用时走普通 Bearer / Client Auth 流程。

**Provider 配置草案**

```yaml
apiVersion: aegress.io/v1alpha1
kind: CredentialProvider
metadata: {name: warehouse-dpop, namespace: team-a}
spec:
  type: oauth2ClientCredentials
  tokenEndpoint: {url: https://idp.example.com/oauth2/token}
  clientAuth:
    method: privateKeyJwt
    clientId: aegress-gateway
    privateKeySecretRef: {name: warehouse-client-key, key: private-key.pem}
  clientCredentials: {scopes: ["warehouse.read"]}
  senderConstraint:
    mode: dpop                        # none（默认）| dpop | mtls
    dpop:
      proofKeySecretRef: {name: warehouse-dpop-key, key: dpop-private-key.pem}
      signingAlg: ES256               # 白名单：ES256 | ES384 | RS256 | PS256
      proofLifetime: 60s              # 可选 exp 的窗口；iat 必填
      tokenType: DPoP                 # 期望 token endpoint 返回的 token_type
      useNonce: true                  # 支持 DPoP-Nonce 挑战（use_dpop_nonce），最多重试 1 次
    # mode: mtls
    # mtls:
    #   clientCertSecretRef: {name: warehouse-mtls-client, key: tls.crt}
    #   clientKeySecretRef:  {name: warehouse-mtls-client, key: tls.key}
    #   upstreamTlsProfile: warehouse-mtls   # 可选：引用上游 TLS profile（CA 等）
```

字段与校验约束：

- `mode: dpop` 必须配置 `dpop.proofKeySecretRef`（PEM 私钥 PKCS#8/SEC1），算法需与 `signingAlg` 匹配（EC P-256→ES256、P-384→ES384；RSA→RS256/PS256）；`crypto` 使用 rustls 同源的 aws-lc-rs/ring 后端，不引入额外 OpenSSL。
- `mode: mtls` 必须配置 `clientCertSecretRef` + `clientKeySecretRef`（可带证书链）；CDP 加载时校验证书与私钥匹配、证书未过期、含 ClientAuth EKU。
- 所有约束 Secret 必须与 Provider 同 namespace 且带 `aegress.io/credential=true` 标签；值只经 mTLS 快照进入 CDP 内存，用 `secrecy`/`zeroize` 包装，不出现在日志、审计、指标、错误消息中，不落盘。
- 与 provider 类型的适用关系：
  - 适用于由 Rust CDP 在请求期执行的 flow：`oauth2ClientCredentials`、`oauth2TokenExchange`、`jwtBearer`。
  - `oauth2RefreshToken` 由 Go 控制面单写者刷新；v1 不支持叠加发送方约束（否则控制面必须持有证明密钥/证书，违背“证明秘密只在 CDP 内存”），配置后 Provider `Invalid`；Phase 2 可用 CDP 单写者租约扩展。
  - `staticSecret` 不参与令牌绑定（API key 没有发送方约束语义）；`mode != none` 时 Provider `Invalid`。纯传输层 mTLS 归上游 TLS profile，不属于本节。
  - `workloadAuthorizationGrant` 两段式换取：第一段向 WIP、第二段向资源 AS 的请求均需按配置附加 DPoP proof / 客户端证书；v1 标为实验性支持，默认仅允许 `none` 或 `dpop`。

**DPoP 流程（RFC 9449）**

1. 向 token endpoint 换取 token 时（`oauth2TokenExchange` / `oauth2ClientCredentials` / `jwtBearer`），CDP 用证明私钥生成 `DPoP` proof（`jti` 随机、`htm=POST`、`htu`=token endpoint URL 去除 query/fragment、`iat`=now、可选 `exp`=iat+`proofLifetime`）并附在请求上；不得出现重复 `DPoP` 头。若上游 token endpoint 支持密钥绑定，可同时发送 `dpop_jkt`（公钥 JWK thumbprint）。
2. 校验响应：`token_type` 必须为配置期望值（如 `DPoP`，大小写不敏感）；**若期望 DPoP 而返回 `Bearer` 则视为换取失败，不降级**。若 access token 是 JWT，可校验 `cnf.jkt` 与本地公钥 thumbprint 一致（不透明 token 无法本地检查，依赖上游校验）。缓存条目记录 `senderConstraint: dpop` 与密钥 thumbprint。
3. 转发上游请求时，CDP 为**每个 HTTP 请求**重新生成 `DPoP` proof：`htm`=规范化后的 method、`htu`=`https://<canonical host><path>`（不含 query/fragment，默认端口省略）、`iat`、`jti`、`ath`=base64url(SHA-256(access token))（访问受保护资源时按 RFC 9449 必填）；注入 `Authorization: DPoP <token>`（`prefix` 默认变为 `DPoP `，placeholder 模式下占位符同样以该前缀匹配）和 `DPoP: <proof>`；客户端自带的值被剥离。
4. 上游返回 `401` 且 `WWW-Authenticate: DPoP`、`error="use_dpop_nonce"` 时，CDP 读取 `DPoP-Nonce` 响应头（按 origin 有界缓存，上限 64 条），用带 `nonce` 的 proof 重试一次；若提示 token 无效且请求可安全重放，按 §2.4 刷新 token 并重试一次。其余 DPoP 错误 fail-closed。
5. 证明密钥轮换：Secret 更新后快照版本变化，CDP 使该 provider 的缓存全部失效并重新换取绑定新密钥的 token；旧 token 不再使用。

**mTLS 绑定流程（RFC 8705）**

1. 对 token endpoint 与上游资源请求，CDP 的 rustls 客户端使用 provider 指定的客户端证书/私钥进行 mTLS（`with_client_auth_cert`）；上游用证书身份与 token `cnf["x5t#S256"]` 绑定校验。上游服务端证书校验保持严格。
2. Gateway → 上游连接池按 `(scheme, dst IP, dst port, canonical host, upstreamTlsProfile, senderConstraintProfile 指纹)` 隔离；不同客户端证书/约束模式不共享连接。
3. 注入的 header 形态与普通 Bearer 相同（默认 `Authorization: Bearer <token>`，`prefix` 可配）；发送方约束由 TLS 层完成。上游返回 401 时按可安全重放规则刷新一次，**不降级**到无客户端证书连接。
4. 仅适用于 gateway 终止客户端 TLS 后重新发起上游 TLS 的 MITM 路径；`passthrough` 规则由客户端直接与上游做 mTLS，不经过本节。

**缓存与失败语义**

- Token 缓存 key 纳入约束维度：`(provider, 约束模式, 证明密钥 thumbprint 或客户端证书 SHA-256, 身份指纹?, audience/resource/scopes)`；`oauth2TokenExchange` 仍严格按身份隔离。密钥/证书变化使旧条目不可达。
- `senderConstraint` 省略或 `mode: none`：默认路径，不读取任何约束 Secret。
- 启用后任何环节失败（Secret 缺失/标签不符/证书过期/密钥不匹配、token endpoint 未返回期望 `token_type`、nonce 重试后仍失败、上游 mTLS 握手失败）→ **fail-closed**：不转发请求、不降级为 Bearer 或无客户端证书、不缓存失败 token；错误映射为 `502`/`503`，审计仅记录 provider 名、模式与错误类别。
- 指标：`aegress_sender_constraint_total{provider, mode, result}`（低基数）；不记录 token/nonce 值。
- 该能力不改变策略模型：是否启用由 Provider 配置决定，凭证规则集仍需被 `EgressPolicy` 的 allow 规则引用且精确绑定 host/path/method（见设计 02）。

## 3. 与参考项目的能力对照

| 能力 | OpenShell | OpenKruise Agents | kagent | agentgateway | Aegress 设计 |
| --- | --- | --- | --- | --- | --- |
| 凭证注入不落负载 | 占位符 + proxy 替换 | placeholder + tokenTransformation | placeholder 存在才替换 | 后端认证注入 | **overwrite（默认）/ placeholder 可选，必须精确 host** |
| 静态 Secret | 支持 | 支持（K8s Secret） | 支持 | 支持 | 支持（带标签的 Secret） |
| OAuth2 client credentials | 部分（refresh token 为主） | 否 | 否（外部 gRPC provider 可自实现） | 支持 | **原生 Rust CDP** |
| RFC 8693 Token Exchange | 否 | 否 | 否 | 支持 | **原生 Rust CDP，按身份隔离缓存** |
| RFC 7523 JWT Bearer | 否 | 否 | 否 | 支持 | **原生 Rust CDP** |
| SSO refresh 轮换 | gateway 托管 | 否 | 否 | 外部 STS/controller | **Go 控制面单写者刷新 + 回写 Secret** |
| WAG | 否 | 否 | 否 | 支持（1.9+） | 实验性支持（两段式） |
| 凭证规则复用 | Provider profile | SecurityProfile | EgressPolicy | 后端策略 | **CredentialProvider → CredentialSet → CredentialRuleSet → EgressPolicy 引用** |
| 交互式用户 OAuth | 否 | 否 | 外部 | 支持（STS + elicitation） | Phase 2 `aegress-broker`（KMS 加密） |
| DPoP / mTLS 发送方约束 | 否 | 否 | 否 | 部分 | **可选 Provider 能力**：`senderConstraint: none\|dpop\|mtls`，默认关闭；CDP 内存持有证明密钥/客户端证书，启用后 fail-closed，缓存键含约束模式 |

## 4. 待确认项（与身份/凭证相关）

1. **默认身份受众**：projected token `audience` 默认 `aegress`，还是直接配置为下游 IdP 受众？前者更安全/通用但要求 IdP 信任 Aegress/K8s issuer 并接受该受众；后者少一层信任但每个 IdP 受众不同（可能需要多个 projected token 卷/路径）。
2. **是否 v1 就支持由 inbound 用户 token 作为 token exchange 的 subject token（On-Behalf-Of 场景）**，还是仅支持 workload identity，把用户委托全部放到 Phase 2？
3. **Refresh token 存储位置**：v1 使用 Kubernetes Secret 回写（简单，受 etcd 加密保护）还是必须接外部 Vault/KMS？（影响控制面复杂度与安全等级）
4. **凭证规则集作用域**：v1 同 namespace 引用是否足够？是否需要 cluster-scoped `ClusterCredentialRuleSet` 或跨 namespace `ReferenceGrant` 供平台团队共享？
5. **Token 交换失败时的短暂宽限**：默认 `maxStale=0`（过期即拒绝）是否符合可用性预期？还是允许例如 30 秒的旧 token 宽限？
6. **发送方约束的实现优先级与范围**：v1 只预留 CRD 字段/schema 并在 Phase 1.5 提供 DPoP + mTLS 原生实现，还是 v1 即交付（feature gate）？DPoP 与 mTLS 哪个优先？mTLS 客户端证书是否需要控制面/外部 PKI 自动签发（CSR 申领）？`staticSecret` 是否需要纯传输层 mTLS（归入上游 TLS profile）？
7. **发送方约束与 refresh token 单写者**：`oauth2RefreshToken` 叠加 DPoP/mTLS 需要 CDP 侧单写者租约（控制面选主、gateway 执行刷新），是否值得在 Phase 2 支持？
