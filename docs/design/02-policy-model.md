# 设计 02：L7 策略模型与黑白名单语义

> 状态：Draft for review。相关：[总体架构](00-overview.md)、[身份与凭证](01-identity-and-credentials.md)、[Rust 数据面](03-data-plane.md)。

## 1. 设计目标

1. **可预测的黑白名单**：任何运维都能回答“这个请求为什么被放行/拒绝、命中了哪条规则、注入了哪些凭证（不显示值）”。
2. **默认拒绝 + Deny 优先**：与 Istio、Cilium、OpenShell 的主流语义一致；allow 是白名单，deny 是黑名单，deny 永不被 allow 覆盖。
3. **凭证绑定可复用、可组合、精确**：`CredentialRuleSet` 按精确域名 + 子路由前缀 + method 绑定 `CredentialSet`，可被多个 `EgressPolicy` 的 allow 规则复用；凭证规则绝不能单独授予出口权限，也不能被引用来放宽出口权限。
4. **不引入表达式/脚本**：没有 CEL、Rego、正则或任意模板；匹配器是封闭、非图灵完备、线性时间的（host 精确/单标签通配、段边界路径前缀、method、MCP method/tool）。
5. **可影子发布**：`audit` 策略可先观察“如果生效会拒绝/放行/注入什么”，再切到 `enforce`。
6. **与 Cilium L4 不重叠**：Cilium 负责 L3/L4 可达性（先于 Aegress 生效，且 Aegress 无法覆盖 Cilium 的 drop）；Aegress 只处理已经到达 gateway 的流量。

## 2. 三层概念分离

| 层 | 载体 | 作用 | 执行点 |
| --- | --- | --- | --- |
| **拦截/重定向（Steering）** | `EgressPolicy.spec.interception` | 决定 Pod 哪些出站 TCP（external 或指定 CIDR、哪些端口）被 REDIRECT 到 redirector | `aegress-init`（Pod 启动时一次性安装） |
| **L7 访问控制（ACL）** | `EgressPolicy.spec.rules[]`（+ `enforcement: enforce|audit`） | 决定一个连接/请求 allow、deny 还是 passthrough | gateway PDP |
| **凭证注入（Binding）** | `CredentialRuleSet` → `CredentialSet` → `CredentialProvider`（被 allow 规则引用） | 决定允许的请求是否换取凭证、注入到哪个请求头、占位符还是覆盖 | gateway PDP 选规则，CDP 解析并注入 |

> 拦截范围在 Pod 准入时固化；ACL 与凭证规则随 Snapshot 热更新。调整拦截 CIDR/端口需要重建 Pod（文档与 webhook 报错信息中明确说明）。

## 3. 核心语义

### 3.1 策略选择与合并

- `EgressPolicy` 是命名空间级资源。`spec.selector.serviceAccounts` 选择该 namespace 下的 ServiceAccount（`["*"]` 匹配该 namespace 全部 SA）。
- 对某个已验签的 `WorkloadIdentity`，选中所有 `namespace == identity.namespace` 且 `serviceAccount` 匹配的 `EgressPolicy`。
- 选中策略按 `enforcement` 分为：
  - `enforce`：参与 allow 授权、deny 拦截与凭证规则选取；
  - `audit`：只产生影子决策日志，**不授予访问、不拦截、不解析/注入凭证**（只记录“将要注入的 provider/set 名称”）。
- **没有 `enforce` 策略选中该身份 → 全部拒绝（`no_policy`）**。只要选中了至少一条 `enforce` 策略，未匹配任何 allow 的请求同样拒绝（`default_deny`）。**不存在 policy 级 default-allow 开关**；需要“先全放行再黑名单”时，必须显式写一条 `action: allow` 的宽规则，再写 deny 规则（deny 仍优先）。

### 3.2 黑白名单判定（Deny Overrides + Allow-list）

对一次已完成身份验签、已确定协议的目标请求，令 `M =` 所有 `enforce` 策略中满足全部匹配条件的规则：

```text
denied  = M 中存在 action == deny
allowed = (非 denied) 且 M 中存在 action == allow 或 passthrough
结果    = allowed ? ALLOW : DENY
```

- 规则是**无序集合（additive）**；allow 规则求并集，不做“第一条匹配即停止”。
- 任意 `deny` 命中即拒绝，与规则书写顺序、策略 `priority`、allow 规则多少无关。
- 无任何规则命中 → 拒绝。
- `passthrough` 在 L7 阶段（见 4.2 的例外情形）按“允许但不注入凭证”处理；它只是 allow 的更严格形式（要求在 TLS 阶段就直接放行原始字节）。
- 一次请求命中多条 allow 规则时，所有命中 allow 规则引用的 `CredentialRuleSet` 都参与凭证规则解析（见第 5 节）。

### 3.3 规则匹配字段

每条规则 `spec.rules[].match` 内部：**不同字段之间是 AND；同一字段的列表内部是 OR；字段省略或空列表 = 该维度不约束**（因此 `match: {}` 匹配一切，只应显式用于 allow-all/deny-all）。

| 字段 | 语法 | 匹配对象 | 备注 |
| --- | --- | --- | --- |
| `hosts` | 精确 DNS 名（`api.openai.com`）；`*.example.com`（通配**恰好一个最左 label**，不匹配 `example.com` 也不匹配 `a.b.example.com`）；`*`（任意 host） | HTTPS：HTTP `Host`/`:authority`（L7 阶段）或 TLS SNI（TLS 预检阶段）；明文 HTTP：`Host` | 小写、去尾点、IDN 只接受 punycode（`xn--`）；不允许 IP 字面量（IP 用 `destCIDRs`）；不允许部分通配（`api-*.example.com`） |
| `pathPrefixes` | 以 `/` 开头的路径前缀，如 `/v1`；段边界匹配：`/v1` 匹配 `/v1`、`/v1/...`，不匹配 `/v10`；`/` 匹配所有 | 规范化后的 URL path | 规范化见 3.5；不带通配符/正则 |
| `methods` | 大写 HTTP method，如 `GET`、`POST`；`*` 或省略 = 任意 | HTTP method | 非 HTTP 协议无法匹配此字段 |
| `ports` | 1–65535 的整数列表 | 原始目的 TCP 端口（PROXY v2 中的 dst port） | 省略 = 任意端口；与 Host 头里写的端口无关（端口以实际连接目的为准） |
| `destCIDRs` | CIDR 列表（IPv4/IPv6，自动 canonicalize） | 原始目的 IP（PROXY v2 dst addr） | 连接被重定向前的真实 IP；与 `hosts` 同时存在时两者都要满足 |
| `mcp.methods` | JSON-RPC `method` 的精确值或 `*` | MCP JSON-RPC 请求的 `method`（如 `tools/call`、`tools/list`） | 见 3.6 |
| `mcp.tools` | `tools/call` 的 `params.name` 精确值或简单 `*` glob（如 `read_*`，仅做线性时间前后缀/通配匹配） | MCP tool 名 | `mcp.tools` 非空时只对 `tools/call` 且带字符串 `params.name` 的请求生效 |

### 3.4 规则动作

| 动作 | 允许的字段 | 语义 |
| --- | --- | --- |
| `allow` | 全部 | 白名单授权；可引用 `credentialRuleSets`；TLS 阶段触发 MITM 检查（以便做 L7 判定与凭证注入） |
| `deny` | 全部 | 黑名单拦截；优先级最高；不引用凭证；可在 TLS 阶段（只含 host/port/destCIDR 条件时）提前拒绝 |
| `passthrough` | 仅 `hosts`、`ports`、`destCIDRs`、`destinationBinding` | SNI/Host 级透传：TLS 直接隧道到原始目的，不解密、不注入凭证、不能设置 L7 字段/凭证引用；需按 §3.10 绑定目标（`destCIDRs` 非空或 `destinationBinding: resolveHost`）；适用于上游 mTLS、证书固定或网关无法解密的协议 |

### 3.5 Host / Path 规范化与请求安全

**Host（用于与 `match.hosts` 比较）**

1. 取 HTTP `Host`（HTTP/1.1）或 `:authority`（HTTP/2）；缺少 Host 的 HTTP/1.0 请求使用 `destIP` 字符串（不会匹配 DNS host 规则）。
2. 拒绝多个 Host 头、Host 含空白/控制字符/`@`/反斜杠；去掉合法端口后得到 hostname；小写、去尾点；非 ASCII 仅接受 punycode。
3. 匹配使用规范化后的 hostname；上游转发时保留规范化后的 Host（不带用户信息）。
4. TLS 预检使用 SNI（小写、去尾点）；TLS 终止后，L7 匹配使用 HTTP Host；**两者无需相等**，但各自都要通过规则匹配。用于凭证注入的规则必须同时满足：URL 目标（TLS 上游 SNI 取自规范化 Host，实际拨号 IP 取自 PROXY v2 dst）与规则精确 host 一致。

**Path（用于与 `pathPrefixes` / `CredentialRuleSet` 比较）**

1. 取 origin-form path（丢弃 query；不在路径匹配中包含 query）。
2. 拒绝非法 `%` 编码、NUL/控制字符、反斜杠（含 `%5C`）、编码斜杠 `%2F`（含大小写变体）；这些是前缀绕过与后端解析差异的常见来源。
3. 对其余合法 `%XX` 中属于 unreserved 字符（`A-Z a-z 0-9 - . _ ~`）的进行解码；把连续的 `/` 折叠为一个；按 RFC 3986 `remove_dot_segments` 解析 `.`/`..`（若 `..` 试图越过根则拒绝）。
4. 用规范化后的路径做前缀匹配；转发给上游时使用规范化后的路径（与原始 path 相比语义等价，且避免代理与后端理解不一致）。不合法请求直接 `400`（不转发）。
5. 不做大小写折叠（路径大小写敏感）。

**HTTP 框架安全**：依赖 hyper 的严格解析；拒绝 `Content-Length` 与 `Transfer-Encoding` 同时出现或重复冲突；剥离 hop-by-hop 头（`Connection` 列出的头、`Keep-Alive`、`Proxy-Connection`、`TE`、`Trailer`、`Transfer-Encoding`、`Upgrade`，以及 `Proxy-Authorization`、`X-Aegress-*` 内部头）；HTTP/1.1 Upgrade（WebSocket 等）在 MITM 模式下返回 `501`（如确需 WebSocket，使用 `passthrough` 规则，见非目标）。

### 3.6 MCP / JSON-RPC 匹配

- 仅当选中的 `enforce`/`audit` 策略中**存在带 `mcp` 条件的规则**且请求目标是该规则可能命中的 host/port 时，才读取请求体：仅对 `Content-Type: application/json`（或 `+json`）的 POST 生效，最多缓冲 `mcp.maxBodyBytes`（默认 1 MiB，可全局配置并设硬上限 4 MiB）。
- 解析为单个 JSON-RPC 2.0 对象：`method`（字符串）、`params.name`（仅 `tools/call` 时取字符串）。满足 `mcp.methods`（OR）且（当 `mcp.tools` 非空时）满足 tool 名匹配，规则才命中；否则带 `mcp` 条件的规则不命中。
- **JSON-RPC 批量数组**：若存在带 `mcp` 条件的规则且请求是数组，直接拒绝 `403 mcp_batch_unsupported`（防止用批量请求绕过单 tool deny）。
- 请求体超过限额/非法 JSON：带 `mcp` 条件的规则不命中；不带 `mcp` 条件的 allow/deny 规则仍照常生效；请求体原样转发（若未被拒绝）。
- 仅读取并缓存小体积 JSON-RPC 请求体用于匹配与转发；其余请求体流式透传，不整包缓冲。
- 键名 `params.name` 与 MCP 规范一致；不做工具列表响应过滤（工具发现列表过滤是 Phase 2 可选增强，可参考 agentgateway；v1 在 `tools/call` 时以 deny 规则拒绝并审计）。

### 3.7 TLS 预检：何时解密、何时透传、何时拒绝

HTTPS 连接在解密前只有 SNI、目的 IP/port。为了不产生绕过，TLS 阶段采用**保守判定**：

```text
给定 SNI、destIP、destPort、身份、所有 enforce 策略规则：

Step 1（host 级 deny，立即拒绝）
  若存在 deny 规则，其条件只含 {hosts, ports, destCIDRs} 且全部满足
    → 直接拒绝（不发起 TLS 终止握手，记录 deny_tls）

Step 2（需要 L7 检查 → MITM）
  若存在 allow 规则，其 {hosts, ports, destCIDRs} 满足（无论是否含 path/method/mcp）
  或存在 deny 规则，其 {hosts, ports, destCIDRs} 满足且含 pathPrefixes/methods/mcp
    → 终止 TLS 并进入 L7 评估

Step 3（passthrough，原始隧道）
  若存在 passthrough 规则，其 {hosts, ports, destCIDRs} 满足，且目标绑定校验通过（destCIDRs 非空命中，或 destinationBinding=resolveHost 且 orig_dst 属于 host 解析结果）
    → 直接透传原始 TLS 字节到原始目的（不注入凭证）
  若仅 SNI/host 匹配但目标绑定不通过 → 拒绝（destination_unverified），不降级透传

Step 4（默认拒绝）
  → 拒绝（TLS 连接关闭）
```

说明与边界：

- **deny 优先在 TLS 阶段同样成立**：host 级 deny 在 Step 1 先于任何 allow/passthrough 拒绝；L7 级 deny 在 Step 2 强制解密后参与完整评估。
- 一条 allow 规则只要 host/port 可能匹配，就会触发 MITM；即使请求最终因 method/path 不匹配而被 L7 拒绝，也需要先终止 TLS（这是密码学上的必然：不解密无法读取 method/path）。
- **passthrough 被 L7 规则“抢占”**：同一 host/port 同时存在 passthrough 规则与带 L7 条件的 allow/deny 规则时，Step 2 先触发 MITM；L7 评估阶段 passthrough 规则按“允许且不注入凭证”处理。需要严格保留上游 mTLS/端到端加密的 host，应只配置 passthrough 规则，不叠加 L7 规则（编译器对同一精确 host 同时出现 passthrough 与 L7 规则给出 warning，可用 `audit` 先验证）。
- 无 SNI 的 TLS 连接：`hosts` 约束不匹配（只有无 hosts 约束的规则可能命中）；若需要 MITM，用目的 IP 作为证书 SAN 签发叶证书。
- TLS 版本/ALPN：gateway 单独立项终止，支持 TLS 1.2/1.3，ALPN 提供 `h2` 与 `http/1.1`；不支持 HTTP/3（QUIC 在 Pod 内被阻断并回落到 TCP/TLS）。
- 拒绝时在 TLS 层直接关闭连接（可选发送 TLS alert）；明文 HTTP 拒绝返回 JSON `403`。

### 3.8 明文 HTTP 与非 HTTP 协议

- **明文 HTTP**（未被 TLS 包裹的 80 端口 HTTP 请求）：跳过 TLS 预检，直接按 HTTP 请求属性（Host 来自 `Host` 头）做与 3.2 相同的完整评估；host-based allow 需通过 §3.10 目标绑定校验。`passthrough` 规则若 host/port/dest 匹配，表现与 allow 相同但绝不注入凭证（允许客户端自行处理认证）。
- **非 HTTP、非 TLS 的原始 TCP 协议**（例如数据库协议）：无法读取 L7 属性。只有**不含 `hosts`、`pathPrefixes`、`methods`、`mcp` 条件**的规则可评估：
  - 满足 `{ports, destCIDRs}` 的 hostless deny → 拒绝；
  - 否则满足的 hostless allow 或 passthrough → 原始 TCP 隧道（不注入凭证）；
  - 否则拒绝（默认拒绝）。
  - 默认的 80/443 拦截端口一般不会遇到此类协议；若需要放行 Redis/Postgres 等，显式配置 hostless allow + 合适的 `ports`/`destCIDRs`。
- **UDP / ICMP / IPv6 绕过**：不属于 gateway 处理范围；由 `aegress-init`（阻断未标记 QUIC UDP 80/443 与未标记 IPv6）与 Cilium CNP（拒绝未允许的 L4 出站）负责去死。见设计 04。

### 3.9 拦截配置（`spec.interception`）

```yaml
interception:
  mode: external          # external（默认）| cidrs
  cidrs: []               # mode=cidrs 时必填：只拦截这些目的网段
  excludeCIDRs: []        # 两种模式下都生效：显式不拦截
  ports: [80, 443]        # 默认 [80, 443]；仅 TCP；1-65535
```

| 字段 | external 模式 | cidrs 模式 |
| --- | --- | --- |
| 重定向目的 | `0.0.0.0/0` 减去排除项 | 仅 `cidrs` 减去排除项（不自动排除集群 CIDR，需显式写） |
| 自动排除 | 全局 `clusterCIDRs`（Helm/controller 配置，默认常见 `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16`，**部署时必须按实际 Service/Pod CIDR 收紧**）+ `excludeCIDRs`；init 另排除 loopback 与 mark=1 流量 | `excludeCIDRs`；init 另排除 loopback 与 mark=1 流量 |

- 生效选择：选中该身份的 `enforce` 策略中，取配置了 `interception` 的**最高 `priority`** 者；同优先级取名称字典序最小者；均未配置时使用全局默认 `{mode: external, ports: [80,443]}`。
- 拦截范围只在 Pod 准入时计算一次并写入 init 配置；之后修改 `interception` 不会热更新已有 Pod，需重建。控制器/`aegressctl` 提供“哪些 Pod 的拦截配置已过期”的诊断（基于 Pod annotation 中记录的 `interception-revision`）。
- 拦截模式与 Cilium 的关系：Cilium 先决定 Pod 能发哪些 L4 包；被 Cilium 允许且匹配 interception 的 TCP 被 REDIRECT；**未匹配 interception 的流量仍受 Cilium 限制**——托管 Pod 的 CNP 默认只允许 DNS 与到 gateway 的连接，因此不存在“没被 iptables 抓到就直连外网”的旁路。

### 3.10 目标绑定硬化：防止 SNI/Host 伪造绕过（建议默认开启）

`PROXY v2` 中的 `orig_dst` 是沙箱实际 TCP 连接的目的 IP，而 SNI / `Host` 头由客户端自报。若策略只按 SNI/Host 放行，沙箱可连接任意自有 IP 并发送允许域名的 SNI/Host，实现对外外带或越权：

- **HTTPS MITM 路径**：gateway 对上游执行严格的证书校验（`ServerName=canonical_host`、受信根、无 `insecureSkipVerify`），攻击者无法用任意 IP 冒充允许域名，凭证注入同时受证书校验保护。
- **TLS passthrough**：gateway 不解密、无法校验证书，必须在放行前绑定目标。**v1 编译要求**：`passthrough` 规则必须满足其一：`match.destCIDRs` 非空（仅放行显式网段）；或规则设置 `destinationBinding: resolveHost`，gateway 对 host 做有界 DNS 解析（默认 TTL 缓存 30s、最多 8 个 A/AAAA 结果、解析超时 2s，解析失败返回 `destination_unverified`），仅当 `orig_dst.ip` 属于解析结果时放行；两者都未配置 → 规则 `Invalid`。
- **明文 HTTP**：`Host` 头可伪造且无 TLS 证书兜底。host-based 的明文 HTTP allow 规则同样要求 `match.destCIDRs` 非空或 `destinationBinding: resolveHost`，否则请求被拒绝（`destination_unverified`）；`audit` 策略只记录不阻断。
- **原始 TCP**：没有 host 语义，按 `ports/destCIDRs` 授权，不涉及 SNI 伪造。
- **DNS 校验语义**：解析仅用于判定 `orig_dst.ip` 是否属于该 host，不替换实际连接目标（gateway 仍连接 `orig_dst`）；解析缓存有界并随规则/snapshot 更新清空；解析失败 fail-closed。

### 3.11 LLM / SSE 快速透传

- 设定上 LLM API（例如 `api.openai.com` 的 `/v1/responses`、`/v1/chat/completions`、Anthropic/Google 等企业 LLM 端点）就是普通白名单目标：`EgressPolicy` 用 `hosts` + `pathPrefixes` + `methods`（可选 `credentialRuleSets`）授权；策略模型不包含模型名、prompt、token 数等 LLM 语义字段。
- 请求/响应体不因 LLM 语义被读取或缓冲：仅当策略包含 `mcp` 条件且请求可能命中时才读取有界 JSON-RPC 请求体（§3.6）；其余 LLM 请求与所有响应一律流式转发，SSE（`text/event-stream`）等分块响应逐块回写并 flush。
- 无内容审查、无响应缓存、无请求/响应改写；凭证注入仅修改请求头；上游 401 刷新重试仅适用于可安全重放的小请求（见设计 01 §2.4）。

## 4. 凭证规则集与 EgressPolicy 的关联

### 4.1 引用与职责

- `CredentialsRuleSet`（同 namespace）定义“什么请求（精确 host + scheme + pathPrefix + methods）使用哪些 `CredentialSet`”。
- `EgressPolicy` 的 `allow` 规则通过 `credentialRuleSets: [name...]` 引用；`deny` / `passthrough` 规则不允许引用。
- `requireCredentials: true`（仅允许在引用了 `credentialRuleSets` 的 allow 规则上设置）：若该 allow 规则命中且没有解析出**至少一个可注入凭证** → 拒绝（无匹配凭证规则 → `403 credential_required`；匹配但 provider 失败 → `503 credential_unavailable`）。
- 没有 `requireCredentials` 时：命中的凭证规则会注入；没有凭证规则命中则正常转发不带凭证；若命中了凭证规则但解析失败 → 仍然 fail-closed（`503`），因为客户端已依赖该注入。

### 4.2 请求的凭证解析流程（L7 allow 之后）

1. 收集所有命中 `enforce` allow 规则的 `credentialRuleSets`（去重）。
2. 在这些规则集中找匹配当前请求的 credential rule（host 精确相等、scheme 符合、规范化 path 命中 `pathPrefix`、method 命中）。
3. 若没有规则命中：`requireCredentials` 为真则拒绝，否则无凭证继续。
4. 若有规则命中：按特异性选择规则（`pathPrefix` 最长 → 显式 methods 优先于任意方法），得到 `CredentialSet` 列表（去重、保序）。
5. 展开每个 CredentialSet 的 credential 条目，得到 `(provider, inject spec)` 列表；若同一规范化 header 名出现冲突（不同 provider 或不同 prefix）→ `503 credential_conflict`（正常应在编译期被拦截）。
6. CDP 解析每个 provider（缓存/交换/刷新）；任一失败 → 不转发上游，返回 `503 credential_unavailable`（或按错误类型 `502 downstream_credential_error`）；审计记录 provider 名与失败原因（无凭证值）。
7. 按 `inject` 规则修改请求头（overwrite/placeholder），随后转发上游。

### 4.3 匹配示例

| 请求 | 匹配的 credential rule | 结果 |
| --- | --- | --- |
| `POST https://api.openai.com/v1/responses` | `openai-chat-completions`（`/v1` + `POST`） | 注入 `Authorization: Bearer <token>` |
| `GET https://api.openai.com/v1/models` | `openai-models-read`（`/v1/models` + `GET`，最长前缀）或 `/v1` 规则中若 methods 省略则也匹配；通过特异性取最长前缀 | 使用 `/v1/models` 规则关联的 CredentialSet |
| `GET https://api.openai.com/v1/files` | 若只有 `POST /v1` 规则则**不匹配** | 请求若被 EgressPolicy 允许则无凭证转发（`requireCredentials: true` 时 403） |
| `POST https://api.openai.com/v10/chat` | `/v1` 段边界不匹配 `/v10` | 不注入 |
| `POST https://api.openai.com.evil.com/v1/chat` | host 精确匹配失败 | 不注入（且大概率被 EgressPolicy 拒绝） |
| `POST https://api.openai.com/v1/../admin` | 规范化后 `/admin`，不匹配 `/v1`（点段若越过根则直接 400） | 不注入；L7 规则按规范化路径评估 |

## 5. EgressPolicy CRD 草案与示例

### 5.1 字段说明

```yaml
apiVersion: aegress.io/v1alpha1
kind: EgressPolicy
metadata:
  name: research-agent
  namespace: team-a
spec:
  selector:
    serviceAccounts: ["research-agent"]   # 必填、非空；["*"] 匹配 namespace 内全部 SA（不能与其它值混用）
  enforcement: enforce                    # enforce（默认）| audit
  priority: 100                           # 仅用于选择 interception 配置与诊断展示，不影响 allow/deny 优先级
  interception:
    mode: external
    cidrs: []
    excludeCIDRs: []
    ports: [80, 443]
  rules:
    - name: allow-openai
      match:
        hosts: ["api.openai.com"]
        pathPrefixes: ["/v1"]
        methods: ["POST"]
      action: allow
      credentialRuleSets: ["openai-rules"]
      requireCredentials: true
    - name: allow-pypi-read
      match:
        hosts: ["pypi.org", "files.pythonhosted.org"]
        methods: ["GET"]
      action: allow
    - name: deny-internal-names
      match:
        hosts: ["*.internal.example.com", "metadata.google.internal"]
      action: deny
    - name: deny-openai-dangerous-path
      match:
        hosts: ["api.openai.com"]
        pathPrefixes: ["/v1/organization"]
        methods: ["*"]
      action: deny
    - name: passthrough-mtls-vendor
      match:
        hosts: ["mtls.vendor.example.com"]
        ports: [443]
      action: passthrough
      destinationBinding: resolveHost   # 或 match.destCIDRs 非空；否则规则 Invalid（§3.10）
```

> 注意 `deny-internal-names` 的 `*.internal.example.com` 只匹配一层 label（`metadata.internal.example.com` 可以命中，`a.b.internal.example.com` 不命中）。需要覆盖多层子域时显式列出或收紧命名规范；不允许无边界的 `**.` 通配（避免宽泛 deny 造成意外或宽泛 allow 造成越权）。

### 5.2 完整可运行示例（含凭证三件套）

```yaml
# Secret 必须带标签，且被 CredentialProvider 在同一 namespace 引用
apiVersion: v1
kind: Secret
metadata:
  name: openai-exchange-client-key
  namespace: team-a
  labels: {aegress.io/credential: "true"}
type: Opaque
stringData:
  private-key.pem: |
    -----BEGIN PRIVATE KEY-----
    ...
    -----END PRIVATE KEY-----
---
apiVersion: aegress.io/v1alpha1
kind: CredentialProvider
metadata: {name: openai-exchange, namespace: team-a}
spec:
  type: oauth2TokenExchange
  tokenEndpoint: {url: https://idp.example.com/oauth2/token}
  clientAuth:
    method: privateKeyJwt
    clientId: aegress-gateway
    privateKeySecretRef: {name: openai-exchange-client-key, key: private-key.pem}
  tokenExchange:
    subjectToken: {source: workloadIdentity, tokenType: urn:ietf:params:oauth:token-type:jwt}
    requestedTokenType: urn:ietf:params:oauth:token-type:access_token
    audience: https://api.openai.com
    resources: ["https://api.openai.com"]
    scopes: ["api.read", "api.write"]
  cache: {maxTtl: 5m, refreshSkew: 30s, maxEntries: 10000}
---
apiVersion: aegress.io/v1alpha1
kind: CredentialSet
metadata: {name: openai-prod, namespace: team-a}
spec:
  credentials:
    - name: openai-bearer
      providerRef: {name: openai-exchange}
      inject: {type: header, name: Authorization, prefix: "Bearer ", mode: overwrite}
---
apiVersion: aegress.io/v1alpha1
kind: CredentialRuleSet
metadata: {name: openai-rules, namespace: team-a}
spec:
  rules:
    - name: openai-v1-post
      match: {host: api.openai.com, scheme: https, pathPrefix: /v1, methods: [POST]}
      credentialSets: [openai-prod]
    - name: openai-models-get
      match: {host: api.openai.com, scheme: https, pathPrefix: /v1/models, methods: [GET]}
      credentialSets: [openai-prod]
---
apiVersion: aegress.io/v1alpha1
kind: EgressPolicy
metadata: {name: research-agent, namespace: team-a}
spec:
  selector: {serviceAccounts: [research-agent]}
  interception: {mode: external, ports: [80, 443]}
  rules:
    - name: allow-openai
      match: {hosts: [api.openai.com], pathPrefixes: [/v1], methods: [POST, GET]}
      action: allow
      credentialRuleSets: [openai-rules]
      requireCredentials: true
    - name: deny-openai-admin
      match: {hosts: [api.openai.com], pathPrefixes: [/v1/organization]}
      action: deny
    - name: allow-python-downloads
      match: {hosts: [pypi.org, files.pythonhosted.org], methods: [GET]}
      action: allow
```

行为：

- `POST /v1/responses`：allow-openai 命中，无 deny → 凭证规则 `openai-v1-post` 命中 → 注入 `Authorization: Bearer <exchanged token>` → 转发。
- `GET /v1/models`：allow-openai 命中；credential rule `openai-models-get`（更长前缀）命中 → 注入。
- `POST /v1/organization/...`：allow-openai 命中，但 deny-openai-admin 也命中 → **拒绝**（deny 优先）。
- `DELETE /v1/files`：无 allow 规则命中（methods 不含 DELETE）→ 默认拒绝。
- `POST /v1/files`：allow-openai 命中，但无 credential rule 命中（只有 POST /v1 规则？若有 `openai-v1-post` 则 `/v1/files` 会命中并注入）——设计 credential rule 时需明确覆盖面；若想只给 `/v1/responses` 注入，把 pathPrefix 写为 `/v1/responses`。

### 5.3 MCP 工具白名单示例

```yaml
apiVersion: aegress.io/v1alpha1
kind: EgressPolicy
metadata: {name: mcp-sandbox, namespace: team-a}
spec:
  selector: {serviceAccounts: [mcp-agent]}
  rules:
    - name: allow-mcp-readonly-tools
      match:
        hosts: [mcp.example.com]
        methods: [POST]
        pathPrefixes: [/mcp]
        mcp:
          methods: [initialize, tools/list, tools/call]
          tools: ["read_*", "search_*"]
      action: allow
    - name: deny-mcp-destructive-tools
      match:
        hosts: [mcp.example.com]
        pathPrefixes: [/mcp]
        mcp: {methods: [tools/call], tools: ["delete_*", "write_*"]}
      action: deny
    - name: deny-mcp-resource-writes
      match:
        hosts: [mcp.example.com]
        methods: [PUT, DELETE]
      action: deny
```

- `initialize`、`tools/list`：`mcp.tools` 非空只对 `tools/call` 生效，因此 `tools/call` 之外的 `mcp.methods` 命中即允许。
- `tools/call` 且 `params.name=read_status` → allow；`delete_resource` → deny 命中 → 拒绝；不在 `read_*`/`search_*` 的 `create_*` → 无 allow 命中 → 默认拒绝。
- JSON-RPC batch → 403（存在 mcp 规则时）。
- 对 MCP 同一 host 的 GET/SSE 流（非 JSON-RPC）需单独评估：若没有 mcp 条件且 host/method 被 allow 覆盖则放行；带 mcp 条件的规则不命中。

### 5.4 Audit 影子模式示例

```yaml
apiVersion: aegress.io/v1alpha1
kind: EgressPolicy
metadata: {name: migrate-to-allowlist, namespace: team-a}
spec:
  selector: {serviceAccounts: [legacy-agent]}
  enforcement: audit
  rules:
    - name: would-allow-registry
      match: {hosts: [registry.npmjs.org], methods: [GET]}
      action: allow
    - name: would-deny-exfil
      match: {hosts: ["*.pastebin.com", "*.requestbin.net"]}
      action: deny
```

- 审计事件 `mode=audit` 记录 `would_allow` / `would_deny` / `would_inject` 及其规则名，便于切换前验证覆盖面。
- `audit` 策略不影响实际放行（实际放行仍只由 `enforce` 策略决定），不解析凭证，不发起 token 交换。

## 6. 校验与编译规则（控制面）

CRD OpenAPI 做结构校验；controller 的编译阶段做语义校验并产出 Snapshot / 状态条件（参考 Kubernetes `status.conditions`）：

| 校验 | 失败后果 |
| --- | --- |
| `selector.serviceAccounts` 非空；`"*"` 单独出现 | Policy `Invalid`，不参与编译 |
| 规则 `name` 在策略内唯一 | Policy `Invalid` |
| `passthrough` 不含 `pathPrefixes` / `methods` / `mcp` / `credentialRuleSets` / `requireCredentials` | Policy `Invalid` |
| `passthrough` 规则未设置 `destinationBinding: resolveHost` 且 `match.destCIDRs` 为空 | Policy `Invalid`（防止 SNI 伪造绕过，见 §3.10） |
| `destinationBinding` 仅允许 `resolveHost`；用于 passthrough 或 host-based allow | 其它取值/用法 Policy `Invalid` |
| `credentialRuleSets` 只能出现在 `allow` 规则；`requireCredentials` 需同时有 `credentialRuleSets` | Policy `Invalid` |
| 引用的 `CredentialRuleSet` 必须存在且同 namespace | Policy `Invalid`（不部分生效） |
| 被引用的每个 credential rule 的 host 必须被本策略某条 allow 规则覆盖，且 method/path 范围与之有交集（可达性） | Policy `Invalid`（防止误以为会注入/误以为被限制） |
| `CredentialRuleSet.match.host` 必须精确（无通配）、小写、非 IP；`scheme=http` 必须显式 `allowInsecure: true`；`pathPrefix` 规范；`methods` 合法；`credentialSets` 非空且存在 | RuleSet `Invalid` |
| CredentialSet 内同一 header 不得出现两次；header 名不得在禁止列表 | CredentialSet `Invalid` |
| CredentialProvider 的 Secret 必须存在且带 `aegress.io/credential=true` 标签、所需 key 存在 | Provider `Invalid`；引用它的策略/规则不生效（fail-closed） |
| 多条 credential rule 在相同 host/scheme/最长前缀/相同方法特异性下给出不同 credentialSets | 编译期报歧义；相关策略 `Invalid` 或运行时 fail-closed（实现取严格：`Invalid`） |
| 同一精确 host 同时存在 `passthrough` 与需要 L7 的 allow 规则 | Warning event（提示 passthrough 会被 MITM 抢占）；不阻止 |
| `interception.ports` 1–65535 且非空；`mode=cidrs` 时 `cidrs` 非空；CIDR 合法 | Policy `Invalid` |

> 原则：**无效配置不产生部分生效的策略**。策略引用的任一规则集/凭证集/Provider 失效时，该 `EgressPolicy` 标为 `Invalid`，其请求按无策略默认拒绝，防止“误删凭证集导致 allow 仍然放行但无凭证”的静默降级。

## 7. 与其他项目语义对比与取舍

| 项目 | 规则顺序/优先级 | 默认动作 | 凭证关系 | Aegress 的取舍 |
| --- | --- | --- | --- | --- |
| Istio AuthorizationPolicy | CUSTOM > DENY > ALLOW；allow 叠加 | 有 ALLOW 即默认拒绝 | 不涉及（需外挂） | 采用 DENY 优先、allow 叠加、默认拒绝；不引入 CUSTOM 外部表达式扩展 |
| Cilium | allow 叠加；deny 优先；无 L7 deny | 被策略选中即 default-deny | 不涉及 | Cilium 继续负责 L4；Aegress 补齐 Cilium 缺失的 L7 deny 与凭证绑定 |
| OpenShell | 无序规则；deny 优先；最具体 endpoint 决定协议；enforce/audit | 默认拒绝 | provider 独立于网络规则，仅授权 endpoint 可用 | 采用 deny 优先 + 最具体路径/凭证规则 + audit；凭证规则必须由 allow 规则引用且可达 |
| OpenKruise Agents | L4 有序白名单 + L7 优先级 profile（block/bypass/非终止 action） | 白名单/默认拒绝 | SecurityProfile 内 tokenTransformation 直接绑 Secret | 不复制多套优先级；用单一 deny-overrides 模型 + 显式 credential rule 绑定；支持 token exchange |
| kagent | 无序、每 destination 恰一规则；host/port 精确优先；并列拒绝 | 默认拒绝 | 凭证附着在 destination 规则上；占位符存在才替换 | 采用并列拒绝、精确 host 绑凭证、禁止危险 header；默认 overwrite 减少占位符依赖 |
| agentgateway | 路由/后端策略组合；MCP authz 用 CEL allow/deny/require | 依配置 | 后端认证多种 grant | 采用 allow/deny 安全语义；拒绝 CEL，改用类型化 matcher |

## 8. 策略模型待确认问题

1. **Host 通配**：`*.example.com` 限定恰好一层 label（与 kagent 一致，安全可预测）；是否需要支持 `**.example.com`（多层）或前缀通配？当前建议：不支持，按需显式列 host。
2. **Cluster 级基线与共享规则集**：是否需要在 v1alpha1 同时引入 `ClusterEgressPolicy` 与 `ClusterCredentialRuleSet`（平台团队统一定义，namespace 级策略只能在其基础上收窄/追加），还是先用 namespace 级资源 + GitOps 分发？
3. **`pathPrefixes` 是否足够**：用户已明确要求“子路由前缀”；是否还需要 glob（如 `/v1/*/files`）？当前建议 v1 只做段边界前缀，避免通配歧义与性能问题。
4. **明文 HTTP 凭证**：默认完全禁止（`allowInsecure` 默认 false 且加显式 opt-in），还是允许在受信集群内网开启？当前建议显式 `allowInsecure: true` + warning，用于集群内 Service。
5. **Audit 策略是否应触发凭证换取**：当前设计不换取（只记录 provider 名称），避免影子策略触发真实 IdP 调用与成本；是否需要 `audit` 下真实换取以测量延迟/失败率？
6. **MCP 批量请求**：当前直接 403 防绕过；是否需要在 Phase 2 支持逐项评估 batch？
7. **WebSocket / gRPC 透传**：v1 MITM 模式不支持 HTTP/1.1 Upgrade（WebSocket），需用 passthrough 或等 Phase 2 实现；gRPC（HTTP/2）在 MITM 模式下按普通 HTTP/2 流处理（未实现 gRPC 语义级匹配）。
8. **目标绑定硬化**：§3.10 建议默认要求 passthrough 与 host-based 明文 HTTP 具备 `destCIDRs` 或 `destinationBinding: resolveHost`；`resolveHost` 依赖 gateway 侧 DNS 视图与 Pod 一致（集群 DNS、自定义 DNS 配置）。是否在 v1 强制开启，还是在 `audit` 阶段先告警？
