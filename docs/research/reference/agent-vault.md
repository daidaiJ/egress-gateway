# 参考原型：Infisical agent-vault — HTTP 凭证代理、Vault 与审批提案

> 所属专题：[参考原型专题索引](README.md)。调研对象：[Infisical/agent-vault](https://github.com/Infisical/agent-vault)（MIT，`ee/` 目录适用其单独许可证）。快照 commit `d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a`（2026-12-07），调研日期 2027-01-02。
>
> 说明：该仓库 README 已声明此开源仓库不再推荐用于任何场景，新部署应使用 [Infisical Agent Vault](https://infisical.com/docs/documentation/platform/agent-vault/overview) 产品。本专题仍以开源实现作为“凭证代理 + Vault + 审批提案”的完整参考原型。
>
> 事实来源：`internal/mitm/`、`internal/brokercore/`、`internal/netguard/`、`internal/ca/`、`internal/oauth/`、`internal/isolation/`、`internal/proposal/`、`internal/ratelimit/`、`cmd/` 与 `docs/learn/*.mdx`。文中路径均可在该 commit 核对；设计推论统一标注为「**对 Aegress 的启示**」。

## 0. 结论摘要

Infisical agent-vault 是面向 AI Agent 的**凭证代理与保险库**：单个 Go 二进制同时提供控制面 API（`:14321`）与 forward MITM 代理（`:14322`），Agent 通过 `HTTPS_PROXY` 接入，真实凭证只在代理侧解密并注入，Agent 只看到占位符或被替换的认证头。

对 Aegress 最有参考价值的是：**按 vault 隔离的服务匹配与优先级**、**占位符校验与请求体内容类型处理**、**ACE 加密（KEK/DEK + Argon2id）与角色分离**、**OAuth 自动刷新单飞**、**动态 secrets 的懒签发 lease**、**Proposals 人审工作流**（agent 提议 → 人类批准 → 事务合并 → 7 天过期）、**分层限流与 407/429 错误面**、**netguard 逐地址 SSRF 防护**，以及 **`vault run --isolation=container` 的容器隔离运行模型**。其服务匹配缺少 method/header 维度、默认未匹配 passthrough、外部凭证同步失败沿用旧快照，这些与 Aegress 语义存在差异，列于 §9.3。

## 1. 定位与总体架构

```mermaid
flowchart LR
  subgraph Agent["Agent 运行环境"]
    A["AI Agent / MCP / CLI / SDK<br/>HTTPS_PROXY → :14322"] --> RUN["可选：vault run --isolation=container<br/>独立 bridge + OUTPUT DROP"]
  end
  subgraph Server["agent-vault 单二进制"]
    PROXY["forward MITM 代理 :14322<br/>HTTP/1.1 · CONNECT 目标锁定<br/>SoftCA 按 SNI 现签叶证书"]
    CORE["brokercore<br/>服务匹配 · 占位替换 · 注入"]
    API["控制面 API :14321<br/>vault / actor / 服务 / 凭证 / Proposals"]
    DB[("SQLite（默认）/ Postgres HA<br/>ACE 加密凭证 + 请求日志")]
    PROXY --> CORE --> DB
    API --> DB
    CORE -->|"外部凭证存储 / Infisical 动态 secrets"| EXT["Credential Store / Infisical"]
    CORE -->|"SafeDialContext（netguard）"| UP["目标 API"]
  end
```

| 组件 | 路径 | 职责 |
| --- | --- | --- |
| Forward MITM | `internal/mitm/`（`proxy.go`、`connect.go`、`forward.go`、`websocket.go`） | 同一 listener 处理 CONNECT 与绝对形式 HTTP；CONNECT 目标锁定；WebSocket 支持 |
| Broker 核心 | `internal/brokercore/`（`brokercore.go`、`credential.go`、`substitution.go`、`proxyauth.go`、`session.go`、`body.go`、`errors.go`、`logging.go`） | 服务匹配、认证方式、占位替换、代理认证、错误面与日志 |
| 网络防护 | `internal/netguard/netguard.go` | `SafeDialContext`：在 `ControlContext` 中对每个解析地址做检查；封禁元数据与私网；DNS 重绑定防护 |
| CA | `internal/ca/` | SoftCA：ECDSA P-256、根密钥以 DEK 加密存储、支持 ExtraSANs |
| OAuth | `internal/oauth/`（`refresher.go` 等） | access+refresh 凭证、到期前 5 分钟刷新、singleflight |
| 提案 | `internal/proposal/`（`validate.go`、`merge.go` 等） | agent 提服务/凭证变更；人审；事务合并 |
| 限流 | `internal/ratelimit/` | 分层桶、429 + Retry-After |
| 隔离运行 | `internal/isolation/`、`cmd/run_container.go` | `vault run --isolation=container` 的 bridge、init-firewall 与降权 |
| 文档 | `docs/learn/{services,credentials,vaults,security,permissions,proposals,credential-stores}.mdx`、`docs/guides/container-isolation.mdx` | 功能与安全模型 |

## 2. 绕过防治与信任边界

- **连接入口**：`HTTPS_PROXY` 走 `:14322`；`Proxy-Authorization` 支持 **Bearer** 或 **Basic `token[:vault]`**；缺失或无效凭证返回 **407** 挑战。
- **CONNECT 目标锁定**：隧道建立时锁定目标，内层 HTTP 的 `Host` 不能改变实际隧道目的地。
- **MITM 协议约束**：仅 HTTP/1.1（ALPN 固定），每个 CONNECT 都在代理内终止 TLS。
- **头部清洁**：token、broker 相关头与 hop-by-hop 头在转发前剥离；注入的认证头总是覆盖客户端输入（先删除再设置）。
- **出站 TLS**：代理重新发起上游 TLS 时严格校验系统根证书。
- **SSRF / 元数据防护（netguard）**：
  - `SafeDialContext` 在 `ControlContext` 中对**每个解析地址**逐一检查；
  - 永久封禁云元数据 `169.254.169.254` 与 `fd00:ec2::254`；
  - 默认封禁私网、loopback、link-local、ULA、CGNAT、unspecified；
  - 通过解析后逐地址校验防止 DNS 重绑定。
- **运行隔离**：
  - host 模式（默认）是**协作式**隔离，依赖 Agent 自愿使用代理；
  - `vault run --isolation=container` 为每次运行创建独立 Docker bridge 与 init-firewall：iptables OUTPUT DROP（IPv4 + IPv6），仅放行 loopback、ESTABLISHED 与 `host.docker.internal` 的两个代理端口；不配 DNS 规则、使用 `/etc/hosts` 解析；`gosu` 降为非 root、cap-drop、`no-new-privileges`。
- **WebSocket 限制**：占位替换支持 WebSocket，但仅限未压缩、未分片的文本帧，且帧大小 ≤ 1 MiB。

**对 Aegress 的启示**：netguard 的“解析后在 `ControlContext` 对每个地址检查 + 永久封禁元数据 + DNS 重绑定防护”可直接并入 Aegress 上游连接与 IdP/JWKS 出站（设计 02 §3.10、设计 03 §5）。`vault run --isolation=container` 的 OUTPUT DROP 规则（IPv4+IPv6、仅 loopback/ESTABLISHED/代理端口、`/etc/hosts` 无 DNS）可作为 Aegress e2e 测试与 `aegress-broker`（Phase 2）成对部署的隔离模板；Aegress 自身仍以 Cilium CNP + init 护栏作为 Pod 内绕过防治（设计 04、设计 05 §3）。

## 3. 数据面：Forward MITM 与服务匹配

### 3.1 请求处理

1. 客户端以 `Proxy-Authorization`（Bearer 或 Basic `token[:vault]`）连接 `:14322`；缺失/无效返回 407。
2. CONNECT 或绝对形式 HTTP 进入监听器；CONNECT 建立后内层请求头无法改变隧道目标。
3. 代理终止客户端 TLS（仅 HTTP/1.1，固定 ALPN；叶证书按 SNI 现签，SoftCA：ECDSA P-256、叶 TTL 24h、LRU 1024、根密钥以 DEK 加密存储、支持 ExtraSANs）。
4. 按 vault 的服务定义匹配 host/port/path。
5. 按服务的 `auth`（bearer / basic / api-key / custom / passthrough）与 substitutions 在请求的 path、query、header、body（及 WebSocket 文本帧）中做占位替换。
6. 经 netguard `SafeDialContext` 解析并校验地址后，对上游发起严格校验证书的 TLS 请求并转发。

### 3.2 服务匹配与优先级

- **匹配字段**：host 精确或 `*.` 单标签通配；可选 `:port`；可选内联 path glob（`*` 贪婪且可跨 `/`）。**不匹配 method 或 header**。
- **优先级**：host 精确 > 通配；端口更具体优先；最长字面路径前缀优先；同优先级按声明顺序。
- **未匹配**：默认 **passthrough**；可按 vault 设置 `unmatched_host_policy=deny`，返回 403 并附 `proposal_hint`。
- **禁用服务**：返回 403。

### 3.3 占位替换（substitutions）

- **位置**：path、query、header、body、websocket；`in` 列表即安全边界（未列入的位置不做替换）。
- **占位符校验**：长度 ≥ 4 字符；必须含 `__` 或非字母数字字符；仅允许 RFC3986 unreserved 字符；区分大小写。
- **请求体处理**：按 `Content-Type` 分支——JSON 做转义、form 做编码、multipart 跳过；带 CRLF 防护。
- **WebSocket**：仅未压缩、未分片文本帧，≤ 1 MiB。

**对 Aegress 的启示**：占位符字符集/长度/大小写校验与“`in` 列表即安全边界”可直接补入设计 01 §2.5 的 placeholder 语法校验；按 `Content-Type` 分支（JSON 转义、form 编码、multipart 跳过）与 CRLF 防护应成为 Aegress 请求体占位替换的测试向量。服务匹配的“精确 > 通配、端口具体、最长字面前缀、声明顺序”可作为 Aegress 凭证绑定在多条规则同时命中时的确定性排序参考；Aegress 仍需保留 method 维度与 deny 优先（设计 02 §3.3、§4）。

## 4. 策略模型

agent-vault 的策略以 **vault** 为隔离单元，服务定义、凭证、角色与未匹配动作都按 vault 管理：

| 维度 | 行为 |
| --- | --- |
| 匹配对象 | host（精确/`*.` 单标签通配）、可选端口、可选内联 path glob |
| 优先级 | host 精确 > 通配 → 端口具体 → 最长字面路径前缀 → 声明顺序 |
| 未匹配 | 默认 passthrough；vault 可设 `unmatched_host_policy=deny`（403 + `proposal_hint`） |
| 禁用服务 | 403 |
| 认证方式 | bearer、basic、api-key、custom（`{{ SECRET }}` 模板）、passthrough |
| 替换面 | path、query、header、body、websocket（由 `in` 列表限定） |
| 身份与权限 | 实例角色 owner/member/no-access；vault 角色 admin/member/proxy；proxy 角色不能读取秘密 |

**对 Aegress 的启示**：vault 级隔离 + 角色分离（proxy 角色不可读秘密）与 Aegress 的 PDP/CDP 分离（ADR-0003）同向，可用于 Phase 2 `aegress-broker` 的权限模型参考。Aegress 的策略语义保持 deny 优先 + default-deny + `audit`（设计 02 §3.2），不采用“未匹配默认 passthrough”；如果配置 `unmatched_host_policy=deny` 的 403 + `proposal_hint` 交互，可作为未来策略提议入口的原型。

## 5. 身份与凭证

### 5.1 身份与权限

- **代理认证**：`Proxy-Authorization` Bearer 或 Basic `token[:vault]`；token 为 256-bit 随机值，服务端仅存 SHA-256。
- **角色**：实例级 `owner/member/no-access`，vault 级 `admin/member/proxy`；`proxy` 角色只能通过代理使用凭证，不能读取秘密值。
- **Actor**：请求日志记录 vault、actor、ingress、method、host、path、匹配服务、credential keys、status、latency、error_code、auth scheme；**不记录值**。

### 5.2 存储与加密（ACE）

- AES-256-GCM，KEK/DEK 密钥包装架构；
- 主密码可选，使用 **Argon2id**（3 次迭代、64 MiB 内存、4 线程）；
- token 仅存 SHA-256；根 CA 密钥以 DEK 加密存储。

### 5.3 凭证类型与刷新

- **静态凭证** + 占位替换 / auth 注入；
- **OAuth 凭证**：保存 access + refresh，到期前 **5 分钟**自动刷新，使用 **singleflight** 合并并发刷新；
- **Infisical 动态 secrets**：请求时懒签发 lease；值只存在内存，元数据持久化，失败时 best-effort revoke；
- **外部 credential store**：同步失败时继续使用旧快照（文档明确说明没有 fail-closed 窗口）。

### 5.4 Proposals（人审变更工作流）

- Agent 通过 CLI/API 提议新增或修改服务与凭证；
- 人类在浏览器或 CLI 中审批；
- 状态：`pending → applied / rejected / expired`（7 天过期）；
- 应用时**事务合并**；
- 凭证槽位支持人工提供、Agent 生成、OAuth、删除；
- 限额：10 / 10 / 20（提案相关配额，见 `internal/proposal/validate.go` 与 `docs/learn/proposals.mdx`）。

**对 Aegress 的启示**：ACE 的 KEK/DEK + Argon2id 参数、token 仅存哈希、proxy 角色不可读秘密可作为设计 01 §2.6 CRD 与 Phase 2 broker 的密码学基线；OAuth 刷新单飞与到期前 5 分钟窗口可对照设计 01 §2.4 的刷新语义（Aegress 另有 `maxStale=0` 约束，需保持）；动态 secrets 懒签发 lease 与 metadata-only 持久化可纳入 Phase 2 凭证提供器候选；Proposals 是 Aegress Phase 2 / 1.5 人工审批与策略提议流程的直接原型（设计 05 §6、§9）。外部 store 同步失败沿用旧快照与 Q6 冲突，见 §9.3。

## 6. 审计与可观测

- **请求日志入 DB**：字段包括 vault、actor、ingress、method、host、path、matched service、credential keys、status、latency、error_code、auth scheme；不记录凭证值。
- **固定错误面**：响应头 `X-Agent-Vault-Proxy-Error`；缺失凭证返回 **502**；未匹配且策略为 deny 返回 **403 + `proposal_hint`**；认证失败 407；限流 429。
- **限流分层**：`AUTH` / `AUTHED` / `PROXY` / `GLOBAL` 四层，超限返回 429 并带 `Retry-After`（`internal/ratelimit/`）。
- 本次调研范围内，文档与源码重点在请求日志、错误面与限流；未突出独立 Prometheus 指标端点或 OTLP 导出。

**对 Aegress 的启示**：请求日志字段集（尤其 `matched service`、`credential keys` 而非值、`error_code`、`auth scheme`）与设计 03 §10.2 的审计事件对齐；固定错误面与错误码（407/403/429/502）避免泄露后端细节，可写入设计 05 §3；分层限流（按认证状态与代理入口分组）可作为 Phase 1.5 每身份限流的过渡模型。

## 7. 部署、接入与管理面

- **形态**：单 Go 二进制；控制面 API `:14321`，forward MITM 代理 `:14322`；SQLite 默认，Postgres 支持 HA；建议与 Agent 部署在不同机器。
- **接入**：给 Agent 设置 `HTTPS_PROXY`，通过 `vault` CLI 或 HTTP API 管理 vault、服务、凭证与 token。
- **隔离运行**：`vault run --isolation=container` 每次运行创建独立 Docker bridge 与 init-firewall（OUTPUT DROP IPv4+IPv6、仅 loopback/ESTABLISHED/`host.docker.internal` 两端口、`/etc/hosts` 解析、无 DNS 规则），`gosu` 降权、cap-drop、`no-new-privileges`。
- **文档**：快速开始、服务/凭证/提案/安全/权限/credential stores 见 `docs/learn/`；容器隔离见 `docs/guides/container-isolation.mdx`。

## 8. 设计取舍与局限

1. **仓库生命周期**：README 明确此开源仓库不再推荐，新部署转向 Infisical Agent Vault 产品；本专题取其实现作为参考原型。
2. **仅 HTTP/1.1 MITM**（ALPN 固定），WebSocket 仅未压缩未分片文本帧 ≤ 1 MiB。
3. **服务匹配无 method/header 维度**；path 为内联 glob（`*` 可跨 `/`）；未匹配默认 passthrough（可按 vault 改为 deny）。
4. **外部 credential store 同步失败沿用旧快照**，明确没有 fail-closed 窗口；与 Aegress `maxStale=0`（Q6）相反。
5. **host 模式为协作式隔离**：依赖 Agent 使用 `HTTPS_PROXY`；强隔离需 `--isolation=container`。
6. **身份为 proxy token + actor + vault 角色**：没有逐请求 workload identity JWT 或 OIDC 集成。
7. **动态 secrets best-effort revoke**：值只在内存、元数据持久化，撤销为尽力而为。
8. **单二进制控制面与代理共享数据库**：适合单实例或小规模，非 Kubernetes CRD / 分块快照分发模型。

## 9. 对 Aegress 的启示

### 9.1 建议直接吸收进 Aegress 实现 / 校验细则

| # | agent-vault 做法 | 证据（agent-vault） | Aegress 落点 | 建议 |
| --- | --- | --- | --- | --- |
| 1 | **占位符语法校验**：≥4 字符、含 `__` 或非字母数字、仅 RFC3986 unreserved、区分大小写；`in` 列表即安全边界 | `internal/brokercore/substitution.go`；`docs/learn/credentials.mdx` | 设计 01 §2.5；设计 02 §3.5 | 纳入 placeholder 校验与测试向量；未列入替换位置时保持原样并审计 |
| 2 | **按 Content-Type 处理 body 替换**：JSON 转义、form 编码、multipart 跳过、CRLF 防护 | `internal/brokercore/body.go`、`substitution.go` | 设计 01 §2.5；设计 03 §4 | 限定 body 替换只在受支持类型与有界体积内；CRLF/编码错误 fail-closed |
| 3 | **注入头先删后设，剥离 hop-by-hop 与 token 头** | `internal/mitm/forward.go`、`internal/brokercore/` | 设计 01 §2.5；设计 02 §4.2 | 保持 overwrite 默认；扩展头名大小写变体与 `Proxy-*` 剥离测试 |
| 4 | **CONNECT 目标锁定（内层 Host 不可改隧道）** | `internal/mitm/connect.go` | 设计 02 §3.10；设计 03 §3.1 | 明确原始目标锁定（443 SNI / 80 Host 识别，调研 02）；内层 Host/SNI 不一致按目标绑定硬化处理 |
| 5 | **netguard 逐地址检查 + 永久封禁元数据 + DNS 重绑定防护** | `internal/netguard/netguard.go` | 设计 02 §3.10；设计 03 §5；设计 01 凭证出站 | 统一 Aegress 所有出站（上游、IdP、JWKS）的 dial guard；封禁表包含 `169.254.169.254`、`fd00:ec2::254` 与 IPv4-mapped 形式 |
| 6 | **服务匹配确定性优先级**：精确 > 通配、端口具体、最长字面前缀、声明顺序 | `internal/brokercore/`；`docs/learn/services.mdx` | 设计 02 §3.3；设计 01 §2.6 `CredentialRuleSet` | 用于多条凭证绑定重叠时的确定性排序；保留 Aegress 的 method 维度与 deny 优先 |
| 7 | **SoftCA 细节**：ECDSA P-256、叶 TTL 24h、LRU 1024、根密钥 DEK 加密、ExtraSANs、出站 TLS 严格校验系统根 | `internal/ca/`；`internal/mitm/proxy.go` | 设计 03 §3.3；设计 04 CA/CSR | 叶缓存 TTL/LRU 与根密钥保护纳入 CA 设计；出站 TLS 始终严格校验 |
| 8 | **ACE**：AES-256-GCM KEK/DEK、Argon2id（3/64 MiB/4 线程）、token 仅存 SHA-256 | `docs/learn/security.mdx`、`internal/crypto`、`internal/auth` | 设计 01 §2.6；设计 05 §3 | 静态加密参数与哈希存储规范纳入控制面 Secret 处理 |
| 9 | **请求日志字段集与固定错误面** | `internal/requestlog/`、`internal/brokercore/errors.go`、`internal/brokercore/logging.go` | 设计 03 §10.2；设计 05 §3 | 记录 matched rule/service、credential key 而非值、auth scheme、error_code；错误体固定，不泄露后端细节 |
| 10 | **分层限流 429 + Retry-After** | `internal/ratelimit/` | 设计 03 §8；设计 05 §6 Phase 1.5 | 作为每身份限流的过渡模型：先按 AUTH/AUTHED/PROXY/GLOBAL 分层，再细化到身份 |
| 11 | **407 代理认证挑战与 Bearer/Basic `token[:vault]`** | `internal/brokercore/proxyauth.go`、`internal/mitm/proxy.go` | 设计 00/03 显式代理入口预留；设计 05 §3 | 若提供显式代理入口，采用 407 同连接重试与选 vault 语法 |
| 12 | **容器隔离运行规则** | `internal/isolation/`、`cmd/run_container.go`；`docs/guides/container-isolation.mdx` | 设计 05 §7 验证；Phase 2 broker 部署 | 复用到 Aegress e2e 隔离测试或 broker 成对部署：OUTPUT DROP v4+v6、仅 loopback/ESTABLISHED/代理端口、`/etc/hosts` |

### 9.2 可作为 Phase 1.5/2 候选能力的参考原型

1. **Proposals 审批工作流**：`pending → applied / rejected / expired(7d)`、事务合并、凭证槽位（人工/Agent/OAuth/删除）、配额（10/10/20）与 `proposal_hint`，是 Aegress Phase 2 交互式 SSO / 策略提议 / 人工审批（设计 01 §2.7、设计 05 §6）的直接参考；需要提升到集群多租户（namespace 作用域、控制面持久化、审计关联）。
2. **动态 secrets 懒签发 lease**：请求时签发、值仅在内存、元数据持久化、best-effort revoke；Aegress 可在 `CredentialProvider` 中增加动态凭证类型时参考，并强化撤销语义（不能只 best-effort）。
3. **OAuth 刷新单飞与 5 分钟提前刷新**：可对照设计 01 §2.4 的单写者刷新与 Q6；Aegress 保持 `maxStale=0`。
4. **ACE 密钥包装与主密码**：用于控制面凭证静态加密与离线部署；Argon2id 参数可作为默认基线。
5. **容器隔离运行模式**：`vault run` 的 bridge + iptables OUTPUT DROP + 降权组合适合作为 Phase 2 broker 的部署隔离参考。

### 9.3 需要保持 Aegress 自身设计、不宜照搬的点

- **未匹配默认 passthrough**：Aegress 坚持 deny 优先 + default-deny（设计 02 §3.2）；若需要 passthrough 必须在策略中显式声明。
- **外部 credential store 同步失败沿用旧快照**：与 Aegress Q6 `maxStale=0` 冲突；Aegress 过期或同步失败即 fail-closed。
- **服务匹配不含 method/header，path 使用可跨 `/` 的 glob**：Aegress 保持 method 维度、段边界前缀、单标签通配与编译期校验（设计 02 §3.3、Q7/Q9）。
- **仅 HTTP/1.1 MITM、WebSocket 仅文本帧 ≤ 1 MiB**：Aegress 需支持 HTTP/2 与 LLM/SSE 流式透传（设计 03 §3.3、§4.1）；WebSocket 按 Q13 在 v1 返回 501，Phase 1.5 再评估。
- **无 workload identity 逐请求验签**：Aegress 以域内身份 JWT + 本地 JWKS 验签（设计 01 §1）为基线，透明模式下评估 Cilium identity / SPIFFE mTLS（调研 02）；proxy token 仅可作为显式代理入口的补充认证。
- **单二进制 + SQLite/Postgres 共享库**：Aegress 保持 Go 控制面编译快照 + mTLS gRPC 分块推送（ADRs 0001、设计 04），数据面不直连数据库。
- **best-effort revoke 与协作式 host 隔离**：Aegress 的撤销与绕过防治依赖快照失效、Cilium CNP 与 fail-closed 契约（设计 05 §3）。

## 10. 与 Aegress 设计对照

| 维度 | agent-vault | Aegress（本方案） |
| --- | --- | --- |
| 形态与范围 | 单 Go 二进制：控制面 API + forward MITM 代理；SQLite/Postgres | Kubernetes 原生 Agent 沙箱出口网关；Go 控制面 + 节点 DaemonSet 网关（数据面首选 agentgateway（Rust）、Envoy 对照，调研 02）；CRD 驱动 |
| 流量接入 | 显式 `HTTPS_PROXY` → `:14322`；CONNECT 与绝对形式 HTTP | Pod init iptables DNAT/REDIRECT 80/443 → 节点 DaemonSet 网关（443 SNI 现签叶证书 + TLS 终止，80 Host；默认无 redirector/PROXY v2，仅强制全量 L7 拦截时加轻量边车；调研 02） |
| 绕过防治 | host 模式协作式；`--isolation=container` 独立 bridge + OUTPUT DROP | Cilium CNP 阻断沙箱除 DNS + 网关端口外的直连出口；Pod init iptables 纳管 80/443（调研 02）；无 SNI/非法 Host 默认拒绝 |
| 身份 | proxy token（Bearer / Basic `token[:vault]`）+ actor + 角色 | 域内身份 JWT（bound SA token 默认，SPIFFE/OIDC 兼容；设计 01）+ 透明模式评估 Cilium identity / SPIFFE mTLS（调研 02，过渡期 Pod IP→SA 映射） |
| 策略模型 | 按 vault：host 精确 > `*.` 通配，端口具体，最长字面前缀，声明顺序；默认 passthrough（可 deny） | 无序 deny 优先 + default-deny + audit；host 精确/单标签通配、段边界前缀、method、MCP tool |
| TLS | 全部 HTTP/1.1 MITM（ALPN 固定）；SoftCA ECDSA P-256、叶 24h、LRU 1024；上游严格校验 | TLS 预检 `Reject/Inspect/Passthrough`；控制面中间 CA + 有界叶缓存；目标绑定硬化 |
| 凭证 | 静态凭证 + auth bearer/basic/api-key/custom/passthrough；OAuth access+refresh；Infisical 动态 secrets | Provider → Set → RuleSet；Static Secret、OAuth2 CC、RFC 8693/7523、SSO refresh、WAG（实验）；PDP/CDP 分离 |
| 注入 | 占位替换 path/query/header/body/websocket（`in` 限定）；先删后设 | overwrite 默认 + placeholder 可选；按精确 host/前缀/method 绑定；`requireCredentials` |
| 发送方约束 | 无 | provider 可选 `senderConstraint: none\|dpop\|mtls`，默认关闭、启用 fail-closed |
| 审批 | Proposals：agent 提议 → 人审 → 7 天过期 → 事务合并；配额 10/10/20 | v1 不设人工审批；Phase 2 `aegress-broker` 规划交互式 SSO；可参考 Proposals 语义 |
| 限流 | 分层 AUTH/AUTHED/PROXY/GLOBAL，429 + Retry-After | v1 未包含；每身份限流列为后续扩展 |
| 审计与指标 | DB 请求日志（不含值）+ 固定错误面；未见独立指标端点 | 结构化审计事件 + Prometheus 指标 + 分布指标；上游 URL 脱敏 |
| 长期运行 | 单实例数据库 + 代理；SQLite/Postgres HA | 7×24 驻留网关；有界缓存/池 + 快照原子切换；数据面不直连数据库 |

## 11. 源码与文档索引（pinned commit `d88065e`）

| 主题 | 路径（agent-vault 仓库） |
| --- | --- |
| Forward MITM：代理、CONNECT、转发、WebSocket | [`internal/mitm/proxy.go`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/internal/mitm/proxy.go)、[`connect.go`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/internal/mitm/connect.go)、[`forward.go`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/internal/mitm/forward.go)、[`websocket.go`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/internal/mitm/websocket.go) |
| Broker 核心：匹配、凭证、替换、认证、请求体、错误与日志 | [`internal/brokercore/`](https://github.com/Infisical/agent-vault/tree/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/internal/brokercore)（`brokercore.go`、`credential.go`、`substitution.go`、`proxyauth.go`、`session.go`、`body.go`、`errors.go`、`logging.go`） |
| SSRF / 元数据防护 | [`internal/netguard/netguard.go`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/internal/netguard/netguard.go) |
| SoftCA | [`internal/ca/`](https://github.com/Infisical/agent-vault/tree/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/internal/ca) |
| OAuth 刷新 | [`internal/oauth/refresher.go`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/internal/oauth/refresher.go) |
| 提案与合并 | [`internal/proposal/`](https://github.com/Infisical/agent-vault/tree/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/internal/proposal)（`validate.go`、`merge.go`、`proposal.go`） |
| 限流 | [`internal/ratelimit/`](https://github.com/Infisical/agent-vault/tree/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/internal/ratelimit) |
| 隔离运行 | [`internal/isolation/`](https://github.com/Infisical/agent-vault/tree/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/internal/isolation)（`docker.go`、`network.go`、`env.go`、`gateway.go`）、[`cmd/run_container.go`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/cmd/run_container.go)、[`cmd/isolation_flag.go`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/cmd/isolation_flag.go) |
| 服务端与 CLI | [`cmd/server.go`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/cmd/server.go)、[`cmd/run.go`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/cmd/run.go)、[`cmd/proposal.go`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/cmd/proposal.go) |
| 文档：服务/凭证/提案/安全/权限/凭证存储 | [`docs/learn/services.mdx`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/docs/learn/services.mdx)、[`credentials.mdx`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/docs/learn/credentials.mdx)、[`proposals.mdx`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/docs/learn/proposals.mdx)、[`security.mdx`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/docs/learn/security.mdx)、[`permissions.mdx`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/docs/learn/permissions.mdx)、[`credential-stores.mdx`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/docs/learn/credential-stores.mdx) |
| 文档：容器隔离运行 | [`docs/guides/container-isolation.mdx`](https://github.com/Infisical/agent-vault/blob/d88065eb7a5b7ed3ce36b0beb19803a714ef5c3a/docs/guides/container-isolation.mdx) |

## 12. 参考链接

- 项目主页：https://github.com/Infisical/agent-vault
- 文档站：https://docs.agent-vault.dev
- 安全模型：https://docs.agent-vault.dev/learn/security
- 服务定义：https://docs.agent-vault.dev/learn/services
- 凭证与占位替换：https://docs.agent-vault.dev/learn/credentials
- 提案工作流：https://docs.agent-vault.dev/learn/proposals
- Infisical Agent Vault（README 指向的新产品）：https://infisical.com/docs/documentation/platform/agent-vault/overview
