# 参考原型：strands-agents/box — 每 box 进程内 egress gateway、Dogwood 策略与凭证保险库

> 所属专题：[参考原型专题索引](README.md)。调研对象：[strands-agents/box](https://github.com/strands-agents/box)（Apache-2.0，Rust）。快照 commit `5c5a238ba601e5a48dfea7e8a2f43792b9f9e021`（2027-01-01），调研日期 2027-01-02。
>
> 事实来源：`crates/egress-gateway/src/`、`crates/policy/`、`crates/credentials/`、`crates/containment/`，以及 `docs/design/{egress,credentials,policy,mcp,security,containment,linux-enforcement}.md`、`docs/user/{egress,policy,security}.md`。文中路径与符号均可在该 commit 核对；设计推论统一标注为「**对 Aegress 的启示**」。

## 0. 结论摘要

strands-agents/box 是面向 Strands Agent 的单机沙箱运行时。每个 box 由一个**受信任的宿主进程**统一持有三类能力：**进程内 egress gateway**、**Dogwood 策略引擎**（Cedar 超集 + 基于历史的状态规则）与**凭证保险库**；受控进程通过 `HTTP(S)_PROXY=http://box:<token>@127.0.0.1:<port>` 接入，并被内核约束为只能访问 gateway 与 telemetry 两个本地端口。

对 Aegress 最有参考价值的是其精细的数据面顺序与拒绝语义：**phantom 校验先于策略与 DNS**、`net:connect` 在解析前与逐地址拨号前各判一次并固定解析结果、**双形式路径规范化与多解路径 403**、**响应脱敏（含跨 chunk 尾部保留、强制无压缩/无 Range、删除 `Set-Cookie`/`Content-Length`）**、**AWS SigV4 重签**、**MCP `mcp:call` 与 URI 规范化**、**backend 重路由**，以及一套清晰的有界默认值（请求体 16 MiB、MCP 历史 16/64 MiB、上游总 deadline 300s、WebSocket 空闲 300s）。box 的“每 box 一个 token、box 内进程共享全部凭证”与通用策略语言不适合 Aegress，列于 §9.3。

## 1. 定位与总体架构

```mermaid
flowchart LR
  subgraph Box["box（受信任宿主进程 = 凭证边界）"]
    APP["受控进程（Agent / Shell / Monty）<br/>HTTP(S)_PROXY → 127.0.0.1:<port><br/>Basic box:<64hex token>"] --> GW["egress gateway<br/>407 挑战 → CONNECT/绝对形式 HTTP<br/>MITM：每次运行内存 CA"]
    GW --> POL["Dogwood 策略引擎<br/>net:connect · http:request · websocket:connect · mcp:call<br/>（含 temporal 历史规则）"]
    GW --> VAULT["凭证保险库<br/>phantom / always · env/aws/credsd/secret-source<br/>AWS SigV4 重签 · 响应脱敏"]
    KERN["内核约束（containment）<br/>受控进程只能连 gateway 与 telemetry 本地端口"] -.-> APP
  end
  GW -->|"解析一次并 pin 地址；每请求新 TLS"| UP["上游 API / MCP Server / AWS"]
  VAULT -->|"credsd:// / env / AWS profile / secret-source"| SRC["凭证源"]
```

| crate | 职责 | 关键路径 |
| --- | --- | --- |
| `egress-gateway` | 代理、MITM、策略执行点、凭证路由、MCP、审计、传输 | `src/proxy/`、`src/intercept/mitm/`、`src/capability/credential/`、`src/mcp/`、`src/audit.rs`、`src/transport/` |
| `policy` | Dogwood 策略引擎（Cedar 超集 + temporal 历史） | `crates/policy/`；`docs/design/policy.md` |
| `credentials` | 凭证源、phantom、AWS 凭证守护接入 | `crates/credentials/`；`docs/design/credentials.md` |
| `containment` | 受控进程的内核约束 | `crates/containment/`；`docs/design/{containment,linux-enforcement}.md` |
| `box` / `cli` / `shell` / `telemetry` / `ingress` | 运行时、CLI、Shell、遥测、入站 | `crates/`；`docs/design/architecture.md` |

## 2. 绕过防治与信任边界

- **代理入口认证**：每次 `box run` 生成随机 64 hex token；代理在**任何策略、DNS 或请求体读取之前**先做 HTTP Basic 407 挑战。无凭证的请求不记日志；凭证错误记录一条 denial。token 只区分 box 内外进程，box 内所有进程共享（**box 即凭证边界**）。
- **内核约束**：受控进程被限制为只能访问 gateway 与 telemetry 两个本地端口（`crates/containment/`、`docs/design/linux-enforcement.md`、`macos-enforcement.md`）。`contain_egress=false` 可显式关闭约束。
- **每次运行内存 CA**：只将证书写入 `<box_dir>/trust/cert.pem`，设置 6 个 CA 环境变量：`SSL_CERT_FILE`、`NODE_EXTRA_CA_CERTS`、`CODEX_CA_CERTIFICATE`、`AWS_CA_BUNDLE`、`REQUESTS_CA_BUNDLE`、`GIT_SSL_CAINFO`；启动时拒绝含私钥的证书文件。
- **宿主信任根**：启动时经 `rustls-native-certs` / `SSL_CERT_FILE` / `SSL_CERT_DIR` 读入一次，禁止任何可写授权触及这些路径。
- **Shell / Monty**：同样经该 gateway，并前置拒绝 loopback、私网、link-local、metadata 以及各类 IPv4 映射与 NAT64 地址。
- **元数据拦截依赖策略**：Dogwood 没有内置 metadata 拦截；策略必须自行写 `forbid`，列出 metadata 域名与 `169.254.*`、`fd00:ec2::254`、Azure/Alibaba/Volcengine 等地址（`docs/user/policy.md`、`docs/design/security.md`）。

**对 Aegress 的启示**：box 的“407 挑战先于策略/DNS/读 body”与“CA 变量 + 宿主信任根启动时只读一次”是显式代理入口与信任 bundle 的干净实现，可并入 Aegress 显式代理入口预留（设计 00、设计 03 §3.3）与 init helper 的 CA bundle 分发（设计 03 §7）。Aegress 的绕过防治依赖 Cilium CNP + init 护栏（设计 04），e2e 可直接复用 box 的 6 个 CA 环境变量列表验证常见运行时信任。**metadata 硬阻断必须保持 Aegress 内置不可覆盖**（设计 02 §3.10），不复制“由策略自行 forbid”的做法。

## 3. 数据面：决策链、路径形式与响应处理

### 3.1 请求决策链

```text
CONNECT host:port 或绝对形式 http
  → net:connect（host + port；deny 则不做 DNS）
  → 解析一次并 pin 地址
  → 对每个地址拨号前再次 net:connect（deny 则不开 socket；按序尝试直到成功）
  → 终止客户端 TLS（每个 CONNECT 都拦截；内层请求 host 必须等于 CONNECT authority）
  → 凭证路由（phantom 检查：缺失/错误 403；位于策略求值之前）
  → http:request（host/port/method/path/body 大小/是否在 CONNECT 内）
  → 新建上游 TLS（内置公开根 + 宿主信任根）
  → 转发；每个上游连接只发一个请求
```

- **DNS 预检与固定**：`net:connect` 拒绝时不发起 DNS；解析结果固定在本次请求，拨号前按地址再次求值。
- **MITM 覆盖**：每个 CONNECT 都终止 TLS，内层 Host 必须与 CONNECT authority 一致。
- **方法处理**：method 统一大写；小写 `CONNECT` 直接 400。

### 3.2 路径规范化与“第二形式”

- **转发形式**：仅解码 unreserved 的 `%` 编码；保留 `%2F`；去除 `.` / `..` 段；策略匹配的 path 不含 query；服务器收到的是规范化后的形式。
- **第二形式**：用于规则、凭证路由与历史匹配——做 unreserved 百分号解码并保留转义的 `;`。
- **多解路径拒绝**：对 `//`、`%2F`、`%5C`、`;` 等可被不同上游以不同语义解释的路径，若凭证选择、访问或历史依赖 path，则在**凭证编辑之前**返回 403。
- **空 query**：保留空 query 的 `?` 边界。

### 3.3 请求体、响应与升级

- **请求体**：默认 16 MiB 整读；超出时按条件流式或拒绝；上游总 deadline 默认 300s。
- **响应脱敏**：流式有界缓冲，头部与 body 中的 secret 替换为 `[REDACTED]`；跨 chunk 时保留 credential 长度尾部；覆盖 `basic_auth` 的 3 种形式与 `query_param` 的多种编码形式；header 名包含凭证时返回 403。
- **压缩与 Range**：凭证 host 强制 `Accept-Encoding: identity`，拒绝压缩或分段响应（GET/HEAD 去掉 Range 头、206 拒绝；纯 `aws://` 除外）。
- **Cookie 联动**：代理接管 Cookie 头时，删除响应的所有 `Set-Cookie`。
- **长度头**：响应移除 `Content-Length`。
- **WebSocket**：握手后双向透传、不读帧；300s 空闲断开。
- **HTTP MCP**：`tools/call` 流式复制并保留历史（16 MiB 上限、总量 64 MiB）。
- **后端重路由**：原 host 做策略判定；解析并检查 backend 地址（携带原 host/port 上下文）；TLS 与 `Host` 使用 backend；可追加路径前缀（严格拒绝可折出前缀的路径）；backend 认证支持 env 或显式 service/region 的 AWS；destination secret 仅作为 phantom 剥离。

**对 Aegress 的启示**：双形式路径 + 多解路径 403 与 nono 的 `ambiguous_path` 同构，建议把 `//`、`%2F`、`%5C`、`;`、空 query `?`、method 大写、小写 CONNECT 400 一并写入设计 02 §3.5 测试向量。响应脱敏的“跨 chunk 保留凭证长度尾部”是流式实现的关键细节，可补入设计 03 §4/§8 与设计 05 §3；`Accept-Encoding: identity` 与拒绝压缩/Range 属于“响应需要改写时的显式例外”，Aegress 主路径（LLM/SSE 流式透传）保持不缓冲不改写，只有未来启用响应脱敏的路由才适用。上游总 deadline 300s、WS 空闲 300s、MCP 历史 16/64 MiB 可对照设计 03 §8 的默认值表。

## 4. 策略模型

- **引擎**：Dogwood，Cedar 超集，支持基于历史的状态规则（temporal）。
- **动作**：`net:connect`、`http:request`、`websocket:connect`、`mcp:call`（工具级 action）。
- **默认与优先级**：空策略或缺失策略拒绝一切；permit 必须显式；forbid 覆盖 permit。
- **历史**：单个引擎维护一份持久历史（`::request` / `::response` / `::error`，含 `output.connected`），策略可用 `when temporal` 引用。
- **`log_only` 模式**：仍保留强制拒绝，且历史跨模式共享。
- **MCP**：stdio server 由自有 sandbox + broker 承载；http server 经 gateway，匹配配置 host 后执行 `mcp:call`；URI 经过规范化，并有 URI 规则可命中性校验；per-tool action 支持工具级控制。
- **Metadata 规则**：无内置拦截；需策略作者显式书写 forbid（见 §2）。

**对 Aegress 的启示**：Aegress 已拒绝 WASM/动态脚本与通用表达式（ADR-0002），Dogwood/Cedar 语言本身不宜照搬；可吸收的是**动作分层**（`net:connect` / `http:request` / `websocket:connect` / `mcp:call`）与 MCP 的 **URI 规范化 + 规则命中性校验**，补入设计 02 §3.6 的 MCP 匹配。`log_only` 仍保留强制拒绝的设计说明“影子模式不能绕过硬件级硬阻断”，与 Aegress `audit` 只记录不授权（ADR-0005）方向一致。历史/temporal 规则在 Phase 2 若需要“基于近期行为的策略”，可作为概念参考，但需评估长期运行状态与多租户隔离成本。

## 5. 身份与凭证

### 5.1 身份边界

box 的本地身份是每次运行随机生成的 64 hex token，只区分 box 内外进程；box 内所有进程共享 token 与所有路由的凭证。身份边界是 **box**，不区分 box 内进程或请求主体。

### 5.2 凭证路由配置

- **路由语法**：`[egress.<name>]`。
- **`destinations`**：`host[:port][/path]`；`*.` 仅匹配子域；path 按整段前缀匹配。
- **`secret.ref` 来源**：`env://NAME`、`aws://PROFILE`、裸 `aws://`、`credsd://`（AWS Credential Daemon，支持 aws/token 两类），以及声明式 `[secret-source.<scheme>]`。
- **注入模式**：`inject=phantom`（默认）要求请求携带正确 phantom，否则 403 且检查先于策略；`inject=always` 直接注入；`placement` 支持 header、`basic_auth`、`query_param`；`set_header` 模式覆写整个头。
- **多凭证组合**：一路由可配置多个 `credential.<id>`；header 与参数位置互斥；只能有一个签名者且必须是最后一个；`required=false` 可跳过。
- **共享范围**：box 内所有进程共享所有路由凭证。

### 5.3 Phantom

- 默认格式 `strands_box_<64hex>`（前缀可配），在本次运行内持久化。
- phantom 校验先于策略求值；缺失或错误 403。
- 响应脱敏覆盖 phantom 对应的真实值（见 §3.3）。

### 5.4 AWS SigV4

- 从 host 推导 service/region；无法识别的 host 拒绝。
- 剥离客户端签名头后由代理重签；客户端使用占位 AWS keys。
- 通配 AWS 路由会告警，并拒绝为未点名的 API Gateway/EC2 host 签名。
- 裸 `aws://` 使用宿主环境身份并告警；SSO provider 未编译。
- 文档显式警告：可写的 `~/.aws` 等价于 `credential_process` 宿主 RCE。

**对 Aegress 的启示**：`secret.ref` 的多来源（env / aws / credsd / 声明式 secret-source）与 `credsd://`（AWS Credential Daemon）可作为 Aegress Phase 2 外部凭证提供器的接口参考（与 OpenSandbox Exchange resolver、nono `cmd://` 并列）。`inject=phantom` 与 `always` 双模式、placement 和 `set_header` 语义可对照设计 01 §2.5；多凭证“仅一个签名者且最后签”是组合注入的重要校验规则，建议补入 `CredentialSet` 编译校验。AWS SigV4 重签细节与 nono 一致，可共用同一组约束。box 的 token 身份粒度不适用于 Aegress 多租户，Aegress 保持域内身份 JWT（设计 01 §1）或透明模式下 Cilium identity / SPIFFE mTLS（调研 02）。

## 6. 审计与可观测

- **认证事件**：无凭证不记日志；错误凭证记录一条 denial。
- **审计模块**：`crates/egress-gateway/src/audit.rs`；请求、凭证路由、策略拒绝与响应脱敏事件由 egress gateway 产出。
- **遥测**：`crates/telemetry/` 与 `docs/user/telemetry.md`；内核约束与平台差异见 `docs/design/platform-differences.md`。
- **错误面**：策略、凭证、协议错误均有固定分类（`src/error.rs`、`src/effect.rs`）；本次调研未逐项列出所有错误码。

**对 Aegress 的启示**：设计 03 §10.2 可吸收“无凭证请求不记日志、错误凭证记一条 denial”的降噪策略，避免未认证探测刷爆审计；同时保留认证失败的有限枚举与固定错误面。

## 7. 部署、接入与管理面

- **运行方式**：`box run` 启动受信任宿主进程与受控进程；代理只监听本地地址，通过 `HTTP(S)_PROXY`、`NO_PROXY`、`NODE_USE_ENV_PROXY=1` 等环境变量与 6 个 CA 变量接入。
- **配置与文档**：`docs/user/config.md`、`docs/user/egress.md`、`docs/user/policy.md`、`docs/user/security.md`、`docs/user/mcp.md`、`docs/user/mcp-policy.md`；平台约束见 `docs/design/{containment,linux-enforcement,macos-enforcement,platform-differences}.md`。
- **约束开关**：`contain_egress=false` 显式关闭内核约束。
- **信任根不可写**：启动时读取宿主信任根一次，禁止可写授权触及这些路径。

## 8. 设计取舍与局限

1. **身份粒度是 box**：token 与凭证在 box 内共享，不区分进程或请求主体。
2. **通用策略语言**：Dogwood/Cedar 超集 + temporal 历史带来表达力，也带来语言运行时、编译与长期状态维护成本。
3. **Metadata 无内置拦截**：依赖策略作者写 forbid，遗漏即暴露。
4. **响应改写限制协议**：凭证 host 强制 identity 编码、拒绝压缩/分段/Range/206；这是响应脱敏的代价。
5. **`~/.aws` 风险**：可写 `~/.aws` 等价于宿主 `credential_process` RCE（文档显式警告）；SSO provider 尚未编译。
6. **WebSocket 不读帧**：握手后双向透传，300s 空闲即断，无法做帧级策略或替换。
7. **`contain_egress=false` 可关闭内核约束**。
8. **无 workload identity**：本次调研范围未见 OIDC / SPIFFE / RFC 8693 token exchange 设计；凭证来源以本地/宿主机来源与 credsd 为主。

## 9. 对 Aegress 的启示

### 9.1 建议直接吸收进 Aegress 实现 / 校验细则

| # | box 做法 | 证据（box） | Aegress 落点 | 建议 |
| --- | --- | --- | --- | --- |
| 1 | **`net:connect` 预检先于 DNS；解析一次并 pin；拨号前逐地址再次判定** | `docs/design/egress.md`；`crates/egress-gateway/src/proxy/` | 设计 02 §3.10；设计 03 §5 | 统一上游 dial 流程：先策略预检 → 解析 → 逐地址 guard/策略 → 用 pin 地址建连；被拒 host 不发起 DNS |
| 2 | **phantom 校验先于策略与 DNS，缺失/错误 403** | `docs/design/credentials.md`；`src/capability/credential/` | 设计 01 §2.5；设计 02 §4.2 | 明确 placeholder 存在性校验发生在解析上游之前；缺失/错误不入转发路径 |
| 3 | **双形式路径 + 多解路径 403（`//`、`%2F`、`%5C`、`;`），空 query 保留** | `docs/design/egress.md`；`src/intercept/mitm/` | 设计 02 §3.5；设计 05 §3 | 纳入规范化测试向量；当凭证选择或审计依赖 path 时，多解路径在凭证编辑前 403 |
| 4 | **小写 `CONNECT` 400；method 统一大写** | `src/intercept/mitm/`、`docs/design/egress.md` | 设计 03 §3.1；设计 02 §3.5 | 增加协议解析边界用例，拒绝非规范方法与折行 |
| 5 | **407 Basic 挑战先于策略/DNS/读 body** | `docs/design/egress.md`；`src/proxy/` | 设计 00 / 03 显式代理入口预留 | 显式代理端口采用 407 同连接挑战；无凭证请求不记日志，错误凭证记一条 denial |
| 6 | **响应脱敏跨 chunk 尾部保留 + 多种编码形式 + header 名含凭证 403** | `docs/design/credentials.md`；`src/audit.rs`、`src/transport/` | 设计 03 §4/§8/§10.2；设计 05 §3 | 若启用响应脱敏，限定显式路由并实现尾部保留、`basic_auth` 3 形式与 query 多编码匹配；主路径保持流式不改写 |
| 7 | **凭证 host 强制 `Accept-Encoding: identity`、拒绝压缩/分段/Range/206（纯 aws:// 例外）** | `docs/design/credentials.md` | 设计 03 §4/§8；设计 05 §3 | 作为“响应需要改写的凭证路由”的显式例外条款，默认路由不启用 |
| 8 | **接管 Cookie 时删除响应 `Set-Cookie`，响应移除 `Content-Length`** | `docs/design/credentials.md` | 设计 01 §2.5；设计 03 §4 | 写入注入语义：代理改写 Cookie 时清理上游 Set-Cookie；改写响应时移除原长度头 |
| 9 | **6 个 CA 环境变量 + 信任根启动时只读一次、禁止可写授权触及** | `docs/design/security.md`、`docs/design/egress.md` | 设计 03 §3.3/§7；设计 05 §3 | 纳入 init helper 的 CA bundle 分发与 e2e 用例 |
| 10 | **有界默认值**：请求体 16 MiB、MCP 历史 16/64 MiB、上游 deadline 300s、WebSocket 空闲 300s | `docs/design/egress.md`、`docs/design/mcp.md` | 设计 03 §8（有界一切） | 对齐默认值表；MCP 需读体时限制体积与总历史 |
| 11 | **MCP URI 规范化与规则命中性校验；`mcp:call` per-tool action** | `docs/design/mcp.md`、`docs/design/policy.md` | 设计 02 §3.6 | 在 MCP 匹配前规范化 URI（大小写/转义/点段/默认端口/file://localhost 等），并验证规则对所有等价形式命中性一致 |
| 12 | **AWS SigV4：从 host 推导 service/region、剥离客户端签名重签、通配路由拒绝未点名 host** | `docs/design/credentials.md` | 设计 01 §2.2（未来凭证类型）；设计 02 §3.10 | 作为 Phase 1.5/2 `awsSigV4` 凭证类型的实现细节（与 nono §4.3 相同约束） |
| 13 | **metadata 与内网地址清单前置拒绝** | `docs/design/security.md`、`docs/user/security.md` | 设计 02 §3.10；设计 05 §3 | 合并 box 清单（`169.254.*`、`fd00:ec2::254`、Azure/Alibaba/Volcengine、IPv4 映射、NAT64）到 Aegress 内置硬拒绝表，且不可被策略覆盖 |

### 9.2 可作为 Phase 1.5/2 候选能力的参考原型

1. **Backend 重路由**：原 host 做策略判定 → 校验 backend 地址 → 以 backend 为 TLS/Host 并可选追加路径前缀，严格拒绝可折出前缀的路径；适用于企业 API 网关/内部服务映射场景，可作为 Aegress 未来 `upstreamOverride` 或 backend routing 字段的原型。
2. **`credsd://` 与声明式 `[secret-source.<scheme>]`**：外部凭证守护/插件化凭证源的原型；Aegress 可据此定义 `CredentialProvider` 的外部提供器类型，但需保持控制面编译与数据面 CDP 边界。
3. **MCP stdio sandbox + broker**：box 为 stdio MCP server 建立独立 sandbox 与 broker；Aegress v1 聚焦 HTTP/JSON-RPC，若未来覆盖 stdio MCP 可参考其边界。
4. **WebSocket 300s 空闲断开与握手后透传**：作为 Aegress Phase 1.5 解除 v1 501 时的基线语义（Q13）。

### 9.3 需要保持 Aegress 自身设计、不宜照搬的点

- **box token 作为身份边界**：Aegress 需要可验证的域内身份（设计 01 §1 的身份 JWT，或调研 02 的 Cilium identity / SPIFFE mTLS）与按身份策略/凭证隔离（ADR-0003），不能退化为“进入 box 即共享全部凭证”。
- **Dogwood/Cedar + temporal 通用策略语言**：Aegress 坚持强类型、非图灵完备声明式匹配（ADR-0002），避免语言运行时与长期历史状态。
- **Metadata 依赖策略显式 forbid**：Aegress 内置不可覆盖的 metadata/loopback/link-local 硬拒绝（设计 02 §3.10）。
- **默认对所有凭证 host 套用 identity 编码并拒绝压缩/Range**：Aegress 主路径承诺 LLM/SSE 流式透传、不缓冲不改写；只有显式启用响应改写的路由才接受这种协议限制。
- **`contain_egress=false` 可关闭内核约束**：Aegress 绕过防治由 Cilium CNP + init 护栏强制，不提供一键关闭。
- **可写 `~/.aws` 触发宿主 RCE**：Aegress 凭证由控制面 CRD 与 Secret 管理，避免把凭证配置放在负载可写路径。
- **无 OIDC/SPIFFE/RFC 8693 等身份与换取链路**：Aegress 保持完整凭证经纪与可选发送方约束（设计 01 §2）。

## 10. 与 Aegress 设计对照

| 维度 | strands-agents/box | Aegress（本方案） |
| --- | --- | --- |
| 形态与范围 | 单 box 运行时的受信任宿主进程（gateway + 策略引擎 + vault） | Kubernetes 原生 Agent 沙箱出口网关；Go 控制面 + 节点 DaemonSet 网关（数据面首选 agentgateway（Rust）、Envoy 对照，调研 02） |
| 流量接入 | 本地 `HTTP(S)_PROXY` + Basic token；407 先于策略/DNS/读体 | Pod init iptables DNAT/REDIRECT 80/443 → 节点 DaemonSet 网关（443 SNI 现签叶证书 + TLS 终止，80 Host；默认无 redirector/PROXY v2，仅强制全量 L7 拦截时加轻量边车；调研 02） |
| 绕过防治 | 内核限制受控进程仅 gateway/telemetry 端口；`contain_egress=false` 可关 | Cilium CNP 阻断沙箱除 DNS + 网关端口外的直连出口；Pod init iptables 纳管 80/443（调研 02）；无 SNI/非法 Host 默认拒绝 |
| 身份 | 每 box 随机 token；box 内进程共享 | 域内身份 JWT（bound SA token 默认，SPIFFE/OIDC 兼容；设计 01）+ 透明模式评估 Cilium identity / SPIFFE mTLS（调研 02，过渡期 Pod IP→SA 映射） |
| 策略模型 | Dogwood（Cedar 超集 + temporal）：`net:connect`/`http:request`/`websocket:connect`/`mcp:call`；空策略拒绝；forbid 覆盖 permit；无内置 metadata 拦截 | 无序 deny 优先 + default-deny + audit；host/前缀/method/MCP；内置 metadata 硬拒绝；无 CEL/正则/通用语言 |
| 路径处理 | 转发形式 + 第二形式；多解路径依赖 path 时 403；空 query 保留 | 拒绝非法 `%`/反斜杠/`%2F`；段边界前缀；建议补齐多解路径 403 与测试向量 |
| TLS | 每个 CONNECT 都 MITM；每次运行内存 CA；6 个 CA 环境变量；宿主信任根只读 | TLS 预检 `Reject/Inspect/Passthrough`；控制面中间 CA + 有界叶缓存；目标绑定硬化 |
| 凭证 | phantom / always；env、aws、credsd、secret-source；AWS SigV4 重签；多凭证组合（单签名者最后签）；响应脱敏 | Provider → Set → RuleSet；Static Secret、OAuth2 CC、RFC 8693/7523、SSO refresh、WAG（实验）；PDP/CDP 分离 |
| 响应处理 | `[REDACTED]` 流式脱敏（跨 chunk 尾部保留）；强制 identity 编码；删 Set-Cookie/Content-Length；WS 不读帧 | LLM/SSE 流式快速透传（不缓冲、不改写）；响应脱敏仅在审计/显式改写路径 |
| 有界默认 | 请求体 16 MiB；MCP 历史 16/64 MiB；上游 deadline 300s；WS 空闲 300s | 有界一切：缓冲/缓存/队列/超时表（具体默认值在设计 03 §8） |
| 审计与观测 | `audit.rs`；无凭证不记日志；错误凭证记一条 denial；telemetry crate | 结构化审计事件 + Prometheus 指标 + 分布指标 + 可选 OTLP |

## 11. 源码与文档索引（pinned commit `5c5a238`）

| 主题 | 路径（box 仓库） |
| --- | --- |
| Egress 设计 | [`docs/design/egress.md`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/docs/design/egress.md) |
| 凭证设计 | [`docs/design/credentials.md`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/docs/design/credentials.md) |
| 策略设计 | [`docs/design/policy.md`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/docs/design/policy.md) |
| MCP 设计 | [`docs/design/mcp.md`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/docs/design/mcp.md) |
| 安全与隔离 | [`docs/design/security.md`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/docs/design/security.md)、[`containment.md`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/docs/design/containment.md)、[`linux-enforcement.md`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/docs/design/linux-enforcement.md)、[`macos-enforcement.md`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/docs/design/macos-enforcement.md) |
| 用户文档（egress / policy / security） | [`docs/user/egress.md`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/docs/user/egress.md)、[`docs/user/policy.md`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/docs/user/policy.md)、[`docs/user/security.md`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/docs/user/security.md)、[`docs/user/mcp-policy.md`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/docs/user/mcp-policy.md) |
| Egress gateway 入口与错误/效果 | [`crates/egress-gateway/src/lib.rs`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/crates/egress-gateway/src/lib.rs)、[`error.rs`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/crates/egress-gateway/src/error.rs)、[`effect.rs`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/crates/egress-gateway/src/effect.rs)、[`audit.rs`](https://github.com/strands-agents/box/blob/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/crates/egress-gateway/src/audit.rs) |
| Proxy / MITM / 传输 | [`crates/egress-gateway/src/proxy/`](https://github.com/strands-agents/box/tree/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/crates/egress-gateway/src/proxy)、[`src/intercept/mitm/`](https://github.com/strands-agents/box/tree/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/crates/egress-gateway/src/intercept/mitm)、[`src/transport/`](https://github.com/strands-agents/box/tree/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/crates/egress-gateway/src/transport) |
| 凭证能力 | [`crates/egress-gateway/src/capability/credential/`](https://github.com/strands-agents/box/tree/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/crates/egress-gateway/src/capability/credential)、[`crates/credentials/`](https://github.com/strands-agents/box/tree/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/crates/credentials) |
| MCP | [`crates/egress-gateway/src/mcp/`](https://github.com/strands-agents/box/tree/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/crates/egress-gateway/src/mcp)、[`crates/egress-gateway/src/boundary/`](https://github.com/strands-agents/box/tree/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/crates/egress-gateway/src/boundary) |
| 策略引擎 | [`crates/policy/`](https://github.com/strands-agents/box/tree/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/crates/policy) |
| 内核约束 | [`crates/containment/`](https://github.com/strands-agents/box/tree/5c5a238ba601e5a48dfea7e8a2f43792b9f9e021/crates/containment) |

## 12. 参考链接

- 项目主页：https://github.com/strands-agents/box
- Egress 设计：https://github.com/strands-agents/box/blob/main/docs/design/egress.md
- 凭证设计：https://github.com/strands-agents/box/blob/main/docs/design/credentials.md
- 策略设计：https://github.com/strands-agents/box/blob/main/docs/design/policy.md
- 安全设计：https://github.com/strands-agents/box/blob/main/docs/design/security.md
- 用户文档：https://github.com/strands-agents/box/blob/main/docs/user/egress.md
