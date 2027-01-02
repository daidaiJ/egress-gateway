# 参考原型：nono — 单机/单 Pod 的 L7 出口代理与凭证注入

> 所属专题：[参考原型专题索引](README.md)。调研对象：[nolabs-ai/nono](https://github.com/nolabs-ai/nono)（Apache-2.0，Rust）。快照 commit `d51bd46bab3f1970b79caa21f3563ba2ec71da08`（2026-12-21），调研日期 2027-01-02。
>
> 事实来源：`crates/nono-proxy`（约 5.1 万行 Rust，全部出口代理逻辑）、`crates/nono`（`net_filter` 与内核沙箱）、`crates/nono-cli`（策略装载、`nono proxy`、`nono why`）、仓库内 `docs/cli`、`docs/protocols`、`neps`。文中所有路径与符号均可在上述 pinned commit 中核对；设计推论统一标注为「**对 Aegress 的启示**」。

## 0. 结论摘要

nono 是面向单机 / 单 Pod Agent 的 **capability sandbox + 进程内出口代理**：supervisor 进程（非沙箱）内运行 `nono-proxy`，被沙箱化的子进程通过内核策略（Linux Landlock + seccomp user notification；macOS Seatbelt）被限制为**只能连接本地代理端口**。代理据此承担域名过滤、选择性 TLS 拦截、L7 method/path 过滤、phantom 凭证替换、会话级人工审批、每路由限流与审计。

对 Aegress 的参考价值集中在 **数据面安全细节与工程边界**，包括：DNS 解析与固定、云元数据硬拒绝、路径归一化与“歧义路径”拒绝、按需 ALPN h2 探测、WebSocket 升级白名单、四态端点策略（`deny`/`approve`/`allow`/`default`）与审批会话作用域、AWS SigV4 与操作级匹配、OAuth 登录捕获（phantom 改写）、SPIFFE 两种用法，以及一套可直接复用的有界资源默认值。nono 的单会话、单用户、本机进程模型与 Aegress 的集群多租户网关形态不同，控制面与身份模型不适用；具体取舍见 §9、§10。

## 1. 定位与总体架构

nono 的产品定位是 “agent runtime security”：单一二进制、无 root 权限即可运行（macOS / Linux / Windows WSL2，亦可作为 Pod 或容器运行），保护范围包括工具沙箱、凭证注入、网络访问、技能/指令供应链验证、审计与回滚。L7 出口网关是其中的“网络访问 + 凭证”部分。

```mermaid
flowchart LR
  subgraph Session["nono 会话（单主机 / 单 Pod）"]
    APP["沙箱子进程<br/>Landlock + seccomp / Seatbelt<br/>NetworkMode::ProxyOnly"] -->|"TCP 127.0.0.1:代理端口<br/>+ 256-bit session token"| PROXY["nono-proxy（supervisor 进程内，非沙箱）<br/>CONNECT 隧道 / 反向代理 / TLS 拦截<br/>HostFilter · EndpointPolicy · RateLimit · Audit"]
    PROXY -->|"重新发起 TLS 或原始隧道"| UP["上游 API / 企业上游代理"]
    PROXY -->|"keyring / env / file / SPIRE / OAuth2 / AWS"| SRC["凭证源"]
  end
  subgraph Ext["独立模式（无沙箱子进程）"]
    EXT["容器 / microVM / Kubernetes Pod"] -->|"HTTP(S)_PROXY + token<br/>connection-info JSON"| STANDALONE["nono proxy（前台进程）"]
  end
```

| 组件 | 职责 | 关键设计点 |
| --- | --- | --- |
| `crates/nono` | 内核级沙箱、`NetworkMode::ProxyOnly`、`HostFilter`、审批/审计公共类型 | 沙箱进程无法直接出网；`HostFilter` 内置不可覆盖的云元数据拒绝表与 link-local 检查 |
| `crates/nono-proxy` | 三种代理模式 + TLS 拦截 + L7 策略 + 凭证注入 + 限流 + 审批 + 审计 | 纯用户态 Rust；`tokio` / `hyper` / `hyper-util` / `h2` / `rustls` / `rcgen` / `mph`；无 WASM / 脚本 / 表达式插件 |
| `crates/nono-cli` | profile 解析与继承、`nono run/shell`、`nono proxy`、`nono why`、宿主机凭证捕获 | profile JSON 组合；独立代理输出 `--connection-info` 供外部负载使用 |

nono 的 L7 代理有两种启动方式：

1. **随会话启动**：`nono run` / `nono shell` 自动拉起 supervisor 内的代理，子进程环境注入 `HTTP_PROXY` / `HTTPS_PROXY`、`NO_PROXY`、SDK base URL（如 `OPENAI_BASE_URL=http://127.0.0.1:<port>/openai`）与 phantom 凭证环境变量；子进程的网络模式设为 `ProxyOnly`。
2. **独立前台代理 `nono proxy`**：无沙箱子进程，面向自带隔离（Docker、Kata、Firecracker、gVisor、Kubernetes Pod）的负载。默认只监听 `127.0.0.1`，支持 `--port`、`--pass`、`--max-connections`（默认 256）、`--allow-domain`、`--credential`、`--allow-endpoint`、`--upstream-proxy`、`--upstream-bypass`、`--allow-http2`、`--proxy-ca-cert/--proxy-ca-key`、`--connection-info <file>`。`--no-auth` 只允许 loopback 监听；对远程客户端（`--listen` 非 loopback）会启用 `deny_loopback_destinations`，拒绝到达本机 loopback/unspecified 服务。

## 2. 绕过防治与信任边界

nono 把“代理策略有效”建立在内核强制之上：策略启用代理时，子进程在内核层面只能连到代理端口；无法强制时默认拒绝运行。

| 平台 | 强制机制 | 备注 |
| --- | --- | --- |
| Linux | Landlock ABI V4+ TCP 端口规则（只放行代理端口）+ **seccomp user-notification 层逐次校验 `connect()` 的真实目的地址**；共享库还安装静态 seccomp 基线与 `io_uring_setup` 拒绝 | Landlock 的 TCP 规则只按端口、不含地址，因此 `ProxyOnly` 始终叠加 seccomp notify 目的地址检查；`--open-port` 这类原始端口授权会放任何目的，文档明确提示域名策略应走代理 |
| macOS | Seatbelt `(deny network*)` + `(allow network-outbound (remote tcp "localhost:PORT"))`，保留 mDNSResponder Unix socket 以解析 DNS | Seatbelt 不能按端口过滤对任意主机的直连；`ProxyOnly` 通过 remote tcp 限定实现 |
| WSL2 | Landlock 仅 V3、seccomp notify 被 WSL2 init 占用 → 无法强制“只能走代理” | 默认 `wsl2_proxy_policy: error` **拒绝运行**域名/凭证代理；必须显式设置 `insecure_proxy` 才可降级启用 |

代理入口的本地认证：

- 每个代理会话生成 256-bit 随机 token，常量时间比较。CONNECT 与明文 HTTP forward-proxy 用 `Proxy-Authorization`（Basic 或 Bearer）；反向代理路由把 token（或其模板化形态）作为 phantom 放在凭证头/路径/查询参数中校验，标准 SDK 无需改造即可自动携带。
- 三档 CONNECT 鉴权：`Disabled`（`--no-auth`）、`Lenient`（沙箱内 `run/shell/wrap`：校验失败仍可隧道，因为 OS 沙箱才是绕过边界）、`Strict`（独立 `nono proxy`：失败返回 `407`）。**TLS 拦截入口始终严格**：拦截是特权操作（签发叶证书并解密），即使沙箱内路径也要求 `Proxy-Authorization`，并按 RFC 9110 在同一连接上完成 `407` 挑战与重试。
- 显式代理开放面治理：`--no-auth` 禁止非 loopback 监听；配置 `no_proxy` 时拒绝与代理放行 host、凭证/L7 路由上游或云元数据重叠的条目，避免客户端旁路代理。

Kubernetes 示例（`deploy/kubernetes`，文档标注为示例而非受支持部署）：nono 在 `restricted` Pod Security Standard 下运行，无需 root/额外能力；依赖 Landlock，因此要求 `allowPrivilegeEscalation: false` 与允许 `landlock_*` 的 RuntimeDefault seccomp。文档建议同时使用 Pod 的 `NetworkPolicy` 作为独立外层 L4 限制。

**对 Aegress 的启示**：Aegress 用 Cilium CNP + init iptables 兜底绕过，与 nono “内核强制不可用则默认拒绝启用代理策略”的姿态同源。可吸收到设计 05 §3/§6 检查清单：当托管 Pod 的 CNP 未生效或 classic sidecar 模式缺少强制护栏时，应 fail-closed 或显著告警；TLS 拦截等特权操作在显式代理入口上要求强认证（407 同连接重试）。

## 3. 数据面：代理模式与选择性 TLS 拦截

### 3.1 三种代理模式

| 模式 | 触发 | L7 可见性 | 关键行为 |
| --- | --- | --- | --- |
| CONNECT 隧道 | `allow_domain` / network profile / host 审批 | 无（TLS 端到端，仅 host:port） | 按 host 过滤后原始 TCP 中继；支持企业上游代理链式转发与 bypass；限流、端点策略、凭证注入、端点审批均不作用于不透明隧道 |
| 反向代理 | `--credential` / `custom_credentials` 路由 | 完整 | `http://127.0.0.1:<port>/<service>/...` → 剥离前缀、按 `inject_mode` 注入、转发到上游；请求体上限 16 MiB（超限 413）；SSE / MCP Streamable HTTP / A2A 响应流式回传不缓冲 |
| TLS 拦截 CONNECT | CONNECT 目标是需要 L7 的路由上游（或 OAuth capture host） | 完整 | 在 gateway 内终止 TLS，逐请求执行端点策略/审批/凭证/限流，再以独立 TLS 连接（严格校验证书，`ServerName=host`）转发上游 |
| 外部代理直通 | `--upstream-proxy` | 无 | CONNECT 链式转发到企业代理；仍强制云元数据拒绝；转发目标只适用静态 host 策略（不触发运行时 host 审批）；`auth` 配置当前未实现，遇到即返回 502 并 fail-closed |

CONNECT 目标若命中某个“声明式路由上游”（仅为提供 `*_BASE_URL` 环境变量而存在、无 L7 需求）或需要 L7 但未启用拦截，代理直接返回 `403`（拒绝类别 `connect_bypasses_l7`），防止客户端绕过反向代理路径上的 L7 检查。

### 3.2 选择性 TLS 拦截（CONNECT intercept）

`requires_intercept` 在路由加载时计算：命中任一即为真——托管凭证（`credential_key` / `oauth2` / `aws_auth` / `spiffe`）、`redeem_phantoms` 非空、端点策略不是 allow-all、`upgrades` 非空。其他 CONNECT 目标保持不透明隧道。

关键流程与约束：

1. **证书与密钥**：每会话生成临时 CA（ECDSA P-256，CA 有效期默认 24h、NotBefore 提前 1h 容忍时钟偏差）；私钥只在内存（`Zeroizing`）并在 Drop 清零，只把 CA 公钥证书写入磁盘（0o400）。按 SNI 现签叶证书（ECDSA P-256）并缓存在会话内；叶证书有效期不超过 issuer；缓存不做 LRU，因为单会话 host 集合天然有界。需要跨会话复用（macOS `--trust-proxy-ca` 或 `--proxy-ca-cert/key`）时加载既存 CA 并校验 **key 与 cert 匹配**；`--proxy-ca-cert` 要求 ECDSA P-256 PKCS#8 私钥，与 `--proxy-ca-validity` 互斥，启动即校验。
2. **信任 bundle**：写入 sandbox 可读的 PEM = 父进程 `SSL_CERT_FILE`（保留企业 CA）+ 系统信任根 + 会话 CA，`SSL_CERT_FILE` 等变量指向该 bundle；系统根为空且无父 CA 时拒绝启动，避免剥离原有 TLS 信任。
3. **ALPN 与 HTTP/2**：服务端 acceptor 提供 `h2`、`http/1.1`。启用 `--allow-http2` 时先对上游做 **h2 探测**（按 host:port 缓存），只有上游确实协商 h2 才向客户端 advertise h2，避免 `NoApplicationProtocol`；h2 路径逐流（stream）解析请求并注入凭证，支持 gRPC 双向流（默认 `max_concurrent_streams=128`、流窗口 2 MiB、连接窗口 16 MiB、发送缓冲 1 MiB；帧级流式不整包缓冲）。同一上游被多个拦截路由命中且 TLS 配置不一致时禁用 h2；`aws_auth`、带 `operations` 的策略与强制 h1 的 OAuth capture 目标固定走 HTTP/1.1。
4. **失败不降级**：叶证书签发失败、SNI 缺失、证书固定（HPKP/硬编码信任）等导致握手失败时断连并审计，**绝不**回退为透明隧道。内部请求路由选择：命中 1 条路由→注入该路由凭证；命中 0 条→无凭证转发；命中 2+ 条且歧义→403。
5. **请求改写与解析**：内层 HTTP/1.1 头解析严格（拒绝 obs-fold、NUL、非法头名/值），头大小上限 64 KiB（431）；forward 统一用 CONNECT 目标的 authority 重写上游 `Host`（不信任内层 Host 头）；上游新建 TLS 严格校验证书；响应按 Content-Length/chunked/close 严格 framing 校验。鉴权只做在外层 CONNECT，内层不再要求 token。
6. **WebSocket**：仅当路由 `upgrades` 白名单中的规范化路径匹配时才转发升级（空列表=一律拒绝，且必须在接触上游前拒绝）；握手校验上游 `Sec-WebSocket-Accept`，转发前剥离 `Host`、`Content-Length`、`Proxy-*` 与凭证头，30s 上游响应头超时；支持带 phantom 头/查询/路径的升级请求在握手前完成凭证替换。
7. **凭证注入模式**：`header`（默认，`Authorization` 默认模板 `Bearer {}`，其他头默认 `{}`）、`url_path`、`query_param`、`basic_auth`；转发前移除 hop-by-hop 头与配置的凭证头（及其所有大小写变体、`Proxy-Authorization`、`Proxy-Connection`）；`proxy` 子块可单独覆盖“代理侧如何解析 phantom”，与出站注入形态解耦。
8. **上游连接**：`forward_request` 统一建连（直连已解析地址或企业代理 CONNECT 链），写请求字节并流式回传响应。连接池 `UpstreamPool` 基于 `hyper_util` legacy Client，`PinnedResolver` 只返回预校验过的地址，未 pin 的 host 直接解析失败（拒绝）；按 `ClientConfig` 隔离池条目（自定义 CA/mTLS 不跨路由共享）。所有上游 TCP 连接设置 keepalive（30s 空闲、10s 间隔、3 次）与 Linux `TCP_USER_TIMEOUT=60s`，避免静默上游让隧道无限挂起。

**对 Aegress 的启示**：Aegress 设计 03 §3.3 对客户端无条件 advertise `[h2, http/1.1]`，建议增加 nono 式“上游 h2 探测缓存 + 同上游 TLS 配置冲突时禁用 h2”；将“TLS 握手/叶证书失败不回退 passthrough”写成 05 §3 fail-closed 明文条款；keepalive + `TCP_USER_TIMEOUT=60s` 可直接补入 03 §5 上游连接超时；证书加载的 key-cert 绑定校验与叶证书不超出 issuer 有效期可加入控制面 CA/叶签发校验。

## 4. 策略模型

### 4.1 配置面与继承

网络策略来自 profile JSON 的 `network` 段（`allow_domain` 可为字符串或带 `endpoints`/`endpoint_policy` 的对象、`deny_domain`、`network_profile` 命名组、`custom_credentials`、`credentials`、`approval_backends`、`upstream_proxy`、`upstream_bypass`、`no_proxy`、`allow_http2`、`rate_limit`）。继承合并语义：

- 数组字段（`allow_domain`、`deny_domain`、`upstream_bypass` 等）子 profile 追加到 base 后去重；`deny_domain` 只增不减。
- 同一域名的多条 `allow_domain` 合并：CLI/profile 追加的路径进入 `allow` 规则，同时保留 base 的 `deny`/`approve` 规则；子 profile 省略 `default` 时继承 base 的 `default`。
- 命令行 `--allow-domain`、`--credential` 等叠加在 profile 之上，CLI 优先。

### 4.2 Host 匹配

- 归一化：去尾点、IDNA/punycode 小写化、拒绝控制字符与不可解析 host；无法归一化即拒绝。
- 通配语法（加载时校验，非法形态直接报错，如部分标签通配 `foo*bar.com`、与 `*.` 混用）：裸 `*` 匹配任意非空 host；前导 `*.` 匹配**一或多层**子域（不匹配 apex）；label 位置上的整段 `*` 只匹配恰好一层。
- 匹配顺序：硬编码云元数据拒绝（`169.254.169.254`、`fd00:ec2::254`、`metadata.google.internal`、`metadata.azure.internal`）→ 解析后 IP 的 link-local 检查（`169.254.0.0/16`、`fe80::/10`，含 IPv4-mapped IPv6）→ 用户 `deny_domain`（含 `host:port` 形式）→ allowlist / `default deny`。私有 RFC1918 地址允许（企业场景），不受硬拒绝。
- **DNS 解析顺序**：先对 hostname 做 allow/deny 预检，被拒的 host 不发起 DNS 解析（避免向该域 nameserver 泄漏查询）；通过后才解析，用全部解析 IP 再过元数据/link-local guard；返回的 `resolved_addrs` 必须用于建连，调用方不得重新解析（防 DNS 重绑定 TOCTOU）。运行时审批放行的 host 同样要做 SSRF guard，审批**不能**覆盖元数据/link-local 拒绝。

### 4.3 端点策略（method + path + AWS operation）

两种写法：遗留 `endpoint_rules`（非空=白名单、未命中拒绝；空=放行所有 method/path）与显式 `endpoint_policy`（`deny` / `approve` / `allow` / `default` 四桶，`default.decision` 默认 `deny`）。匹配顺序固定为 **deny → approve → allow → default**；同一路径同时命中 `approve` 和 `allow` 时会询问（文档提醒把 `allow` 规则移出 `approve` 模式）。凭证路由上的 `endpoint_policy` 与 host 级 `allow_domain` 策略合并评估：host 策略拒绝的请求在凭证路由上同样被拒，且 `deny` 永不进入审批。

Path 规则语法：按 `/` 分段的 glob，`*` 匹配恰好一段、`**` 匹配零或多段；method 支持 `*` 或具体方法（大小写不敏感）；模式与请求路径的尾斜杠在归一化时都去除。归一化顺序：去 query → percent-decode → 折叠重复 `/` → 解析 `.`/`..`（越过根则钳制到根）→ 去尾斜杠。

**歧义路径拒绝**（修复 GHSA-8r33-hr9m-69wh 的设计）：请求原始 path 中若出现上游可能按不同语义解析的片段——`;`（servlet path 参数使 `..;x` 变成点段）、`\`、一次解码后仍残留 `%`、原始 `%2e`/`%2f`、控制字符——则视为 ambiguous。只要该 method 下的策略判定**可能依赖 path**，就拒绝并返回专用规则标签 `endpoint_policy.ambiguous_path`；仅当该 method 适用的全部规则都是无条件 `/**` 捕获（或默认动作本身与 path 无关）时豁免。转发给上游的是**原始 path**，因此歧义不能靠统一归一化消除；nono 选择拒绝而非猜测。

**AWS operations 维度**：`operations` 为操作名 glob（仅 `[A-Za-z0-9_*?]`，大小写敏感），只能用于 `aws_auth` 路由或 AWS 域名上的 `allow_domain` 策略。操作名按请求声明的 wire protocol 从其规范位置读取：`awsJson1_0/1_1` 取 `X-Amz-Target` 点后部分；`awsQuery/ec2Query` POST 取 form body 的 `Action`、GET 取 query 的 `Action`；`rpcv2Cbor/Json` 取路径 `.../service/<id>/operation/<Name>`；REST 服务不适用（按 method/path）。协议无法判定、缺失、畸形或同时出现多种协议字段时解析为字面量 `Unknown`；`"*"` 会匹配 `Unknown`，因此 `default: allow` 搭配 `operations` 时若没有规则拒绝 `Unknown`，实现会给出警告。读取操作名需要请求体，因此相关目标强制 HTTP/1.1 并缓冲请求体（上限 16 MiB）；Reverse proxy 路径遇到 `operations` 规则返回 `501`。

### 4.4 审批（approve）

审批后端（`terminal` / `webhook` / `chain`）既可用于 host 审批（不在 allowlist 的 host:port），也可用于端点策略的 `approve` 规则与 host `allow_domain` 的 `endpoint_policy`。核心语义：

- 后端协议见 `docs/protocols/approval-webhook-v1.md`：`POST` 携带 `{backend, request}`，`request.capability_type` 为 `network`（host/port/protocol/resolved_ips）或 `endpoint`（route_id/credential_route/upstream/method/path/rule_label/operation）；支持 unsigned HTTP、签名平台托管的 submit-then-poll，以及 `unix://` 本地 helper。超时与一切错误都按拒绝处理。
- 作用范围：host 审批的 “Always allow/deny” 按 `(host, port)` 缓存到整个代理会话；端点审批的会话答案仅对 `_ep_` 路由（来自 `allow_domain`）生效，凭证路由自带的 `endpoint_policy` 审批一律一次性。“Always” 覆盖范围为规则模式中第一个 `**` 之前被填实的段 + 请求的具体 method + （若有）AWS operation，键还包含 route、upstream、credential_route，因此通配路由的一个 host 授权不会外溢到另一个 host。
- 有界：会话答案上限 1024（满了不再缓存、继续按未授权询问，失败关闭）；每会话最多 4 个并发 prompt（信号量，每个阻塞线程受自身 deadline 约束）；默认端点审批超时 60s（可配），后端未声明超时时有 600s 兜底；并发相同请求合并为一次 prompt（leader/follower），leader 取消时 follower 得到拒绝。
- 不可审批项：显式 `deny_domain`、端点 `deny`、云元数据/link-local、`network.block`/`--block-net` 硬阻断；`--block-net` 与 `approval_backends` 同时配置在启动前即报错。
- 本地 helper 安全：webhook 可用 Unix socket；若沙箱子进程能写 socket 路径、任一父目录、路径上的 symlink，或拥有该 socket 的 `bind` 授权，`nono run/shell` 会在启动前拒绝运行，防止子进程接管审批端点。

### 4.5 每路由限流

`RouteRateLimiter`：token bucket 按 `requests_per_minute` 补充、容量 `burst`（默认 5，至少 1），桶空时先延迟（最多 `max_delay_secs`，默认 5s）再放行；会超过延迟上限的请求返回 **429**。采用 nginx `limit_req burst/delay` 模型：预留 token 会把计数压到负值，负值下界由 `max_delay` 限制，因此隐式等待队列有界，不会因洪泛自致 DoS。仅对 L7 可见流量生效（反向代理与 TLS 拦截 CONNECT）；不透明 CONNECT 隧道无法计数。

### 4.6 可解释性

`nono why --host <URL>`（可在沙箱内用 `--self`）离线回答某请求是否被允许、命中了哪条规则；`nono profile show/compare/validate` 检查 profile。对应 Aegress 的策略可预测性目标。

**对 Aegress 的启示**：Aegress 设计 02 §3.5 已对非法 `%` 编码、反斜杠、`%2F` 等直接 400；建议吸收 nono 的“歧义路径按判定是否依赖 path 拒绝 + 专用审计标签 `ambiguous_path` + 全 `/**` 豁免”规则，并把 `;` 参数、一次解码后残留 `%`、控制字符一并纳入，附测试向量。审批动作与 `operations` 维度、每路由限流可分别作为 Phase 1.5/2 候选（见 §9.2）。

## 5. 身份与凭证

### 5.1 身份边界

nono 的策略主体是**进程/会话**：本地信任由 256-bit session token + OS 沙箱 + 文件系统权限构成，没有集群级 workload identity 驱动的策略选择，也没有逐请求身份验签。上游身份能力体现为出站凭证类型：SPIFFE JWT-SVID（直接 bearer 或 OAuth2 client assertion）、OAuth2 client credentials、AWS SigV4 等。

### 5.2 Phantom 凭证模型

沙箱内永远拿不到真实凭证：环境变量/配置里是 phantom（通常就是 session token，或 `phantom_format` 渲染出的模板形态）。代理在配置的入站位置（凭证头、URL 路径占位符、查询参数）校验 phantom，通过后替换为真实值：

- `phantom_format`（如 `ghp_{}`、`sk-ant-oat01-{}`）让不具备前缀的客户端也能通过本地格式检查；设置后路由只接受渲染值、拒绝裸 token。模板仅用于兼容，不是每路由 secret。
- `jwt_phantom` 把 phantom 包装成结构合法的三段式无签名 JWT（`alg: none`、`exp` 远期、phantom 放在签名段），供本地解析 JWT 的客户端通过形状检查；真实值仍在转发时注入。
- 凭证加载来源：OS keyring（默认 service `nono`，可用 `keyring://`）、`env://`、`file://`、`op://`（1Password）、`bw://`（Bitwarden）、`apple-password://`（macOS）、`cmd://`（由 supervisor 执行的凭证捕获后端，协议 `nono.credential-provider.v1`，可按请求上下文缓存，元数据/脱敏 stderr 进入审计，secret 不进审计）。
- 内存处理：secret 使用 `Zeroizing<String>`，相关结构实现 `Debug` 时脱敏；所有加载/刷新/捕获到的凭证注册到 `SecretRegistry`，供会话录屏/终端回放脱敏（NEP-0010 §3.1）。

### 5.3 凭证类型

| 类型 | 机制 | 实现要点 |
| --- | --- | --- |
| 静态 Secret | `credential_key` + `inject_mode` | 4 种注入位置；头注入默认 `Authorization: Bearer {}`；转发前剥离凭证头与 hop-by-hop 头 |
| OAuth2 `client_credentials` | `oauth2` 块 | `TokenCache` 按路由持有：启动时首次换取（失败则跳过该路由，请求被拒）；有效期前 30s 同步刷新（读写锁双检、单飞）；token endpoint 30s 超时、响应上限 64 KiB、仅 HTTPS（loopback 例外）；`extra_params` 拒绝覆盖 `grant_type`/`client_id`/`client_secret`/`scope`/assertion 等保留参数；支持 `client_assertion`（SPIFFE JWT-SVID）替代 client secret |
| SPIFFE JWT-SVID | `spiffe: {type: jwt, ...}` | 启动时连不上 SPIRE Workload API 即 fail-closed；每请求经 SPIRE agent cache 取 SVID，剩余寿命 <60s 告警；支持 `audience` 列表与 `svid_hint` 按 SPIFFE ID 选择；X.509-SVID 规划中 |
| SPIFFE JWT 作为 OAuth2 断言 | `auth.client_assertion: spiffe_jwt` | 用 JWT-SVID 走 `urn:ietf:params:oauth:grant-type:jwt-bearer` 换取 access token，缓存到接近过期，再注入 access token（与直接注入 SVID 是两种不同配置语义） |
| AWS SigV4 | `aws_auth` | 用宿主机 AWS 凭证链/SSO profile 为请求签名；请求侧仍持占位凭证 |
| OAuth 登录捕获 | `oauth_capture` + `redeem_phantoms` | 拦截 OAuth token endpoint 响应，把真实 token 改写为 `nono_<64hex>` phantom；host 侧保存映射；API 请求携带 phantom 时仅在准入的消费方/路由上还原 |

**AWS SigV4 细节**：`aws_auth` 与 `credential_key`/`oauth2`/`spiffe` 互斥。upstream 可为具体 host 或受限通配形状（`https://{service}.*.{domain}`、`*.s3.*.{domain}`、显式 region 的 `*.s3.{region}.{domain}`；`{domain}` 限 `amazonaws.com`、`amazonaws.com.cn`、`api.aws`），region 从请求 host 推导。请求 host 必须是规范 `{service}.{region}.{domain}`（或 `{bucket}.s3.{region}.{domain}`），大写、尾点、punycode、非 443 端口、非法 region 一律 403；同一 service 禁止通配路由与具体路由并存。多身份模式下 `aws_auth.profiles` 把“占位 access key ID → 宿主机 profile 名”映射：agent 用占位 key 初始化 SDK 并签名，代理从 `Authorization` 的 `Credential=` scope 读出 key ID 选择真实 profile 重签，key ID 缺失/未列出即 403；占位值是 16–128 位大写字母/数字。预签名 URL（`X-Amz-Credential` 在 query）不覆盖。文档明确警告：返回凭证的服务（STS `AssumeRole`/`GetSessionToken`、ECR `GetAuthorizationToken`）若不配合 `endpoint_policy` 拒绝或审批，agent 会直接拿到可用凭证。

**OAuth 登录捕获细节（`oauth_capture`）**：用于 Claude Code / Codex 这类必须自行完成 OAuth 登录并持久化 token 的客户端。配置 `credential_providers`（`token_endpoints`、`response_fields[{path, kind: opaque|jwt, format?}]`、`request_body`、`request_nonce_fields`、`api_hosts`、`admitted_consumers`）与 `credential_routes`。代理在 token endpoint 响应中把真实 token 字段替换为 phantom，并**在响应发出前缓冲改写**（响应体上限 16 MiB、30s 超时）；后续请求携带 phantom 时，仅当消费方/路由在准入集合内才还原真实值，并支持 JSON/form 请求体（`request_body: auto`）与 `Authorization: Basic` password 槽位的 phantom 还原（username 槽位出现 phantom 直接拒绝）。持久化映射是 host-only JSON 文件（目录 0700、文件 0600，原子写；上限 4096 条、TTL 90 天；使用 command store 时不持久化）。兜底：配置的 capture host 上，未匹配路径或错误响应若包含常见 token 字段，**fail-closed** 而不是把真实 token 流回沙箱。文档明确 JWT-shaped phantom 是合成结构，不得携带 provider secret。

**其他**：`NonceResolver` 把 command-mediation broker 签发的 nonce（`nono_<64hex>`）在请求头中还原为真实凭证（consumer 固定 `proxy.<route_id>`），与工具沙箱的 `capture_credential` 授权联动，解析失败 fail-closed。错误面：无效 phantom 401；策略/AWS 占位 key 未授权 403；限流 429；上游/企业代理/凭证刷新失败 502；凭证捕获失败/托管凭证不可用 503，且 503 响应体为固定 JSON，不透露 helper 输出、参数或后端错误。请求体超限 413。

**对 Aegress 的启示**：SPIFFE 的两种配置语义（直接 bearer vs `client_assertion` 换取）与 Aegress `CredentialProvider` 类型划分天然对应；`aws_auth` + `operations` 可作为 Aegress 未来 `awsSigV4` 凭证类型与“操作级匹配”的完整原型（§9.2）；OAuth 登录捕获是 Phase 2 交互式 SSO 之外的备选路径（§9.2、§9.3）。需注意 nono 的 `TokenCache` 在刷新失败时**返回旧 token 并告警**（“graceful degradation”），与 Aegress Q6 `maxStale=0` 的 fail-closed 语义相反，不应照搬。

## 6. 审计与可观测

- **代理审计事件**（`NetworkAuditEvent`）：记录 mode（`connect` / `connect_intercept` / `reverse` / `external`）、route_id、认证机制（ProxyAuthorization、phantom header/path/query、SPIFFE、OAuth2）、认证结果、是否托管凭证、注入模式、拒绝类别、端点策略动作/规则标签、AWS operation 与读取协议、审批后端、上游（scrub 后的 URL）、SPIFFE 上下文；不记录凭证、请求体与敏感头。
- **拒绝类别有限枚举**：`authentication_failed`、`endpoint_policy`、`managed_credential_unavailable`、`host_denied`、`intercept_handshake_failed`、`upstream_connect_failed`、`connect_bypasses_l7`、`external_proxy_rejected`、`unsupported_upgrade`。
- **缓冲与有界**：每代理会话内存缓冲上限 4096 条事件，可附 live sink 逐条投递；溢出时每类首个事件 WARN，后续降为 DEBUG，避免刷屏。事件 drain 后进入会话审计（`audit-events.ndjson`），会话级有哈希链/Merkle 根，可选 `--audit-sign-key` 在会话结束时对根做一次 DSSE 签名；审计与签名由 supervisor 记录，沙箱子进程无法写入。
- **脱敏**：命令参数与审计谓词对常见 secret 形态做尽力脱敏（`--token VALUE`、header、URL userinfo、敏感 query 参数），可扩展本机 redaction 列表；会话录屏通过 `SecretRegistry` 对代理加载/刷新的凭证做精确脱敏。
- **日志**：`tracing` target `nono_proxy::audit`；`nono why` 提供策略解释；没有 Prometheus `/metrics` 端点（产品形态为单机工具而非集群网关）。

**对 Aegress 的启示**：设计 03 §10.2 的审计事件可对齐 nono 的有限拒绝类别与字段（rule_label、operation/protocol、approval_backend、scrubbed upstream）；“上游 URL 去除 query/userinfo 后再入审计”“secret registry 式精确脱敏”可直接吸收；Aegress 面向集群，还需补齐指标与配额而 nono 无对应设计。

## 7. 部署、接入与管理面

- **Kubernetes**：以普通 Pod（`restricted` PSS、非 root、drop ALL、`allowPrivilegeEscalation: false`）运行 `nono run --network-profile ... --credential ... -- <agent>`；凭证通过 Secret 以 `env://`、`file://` 或 `op://` 注入宿主机侧的 nono 进程，agent 只看到本地代理。仓库示例明确标注“不是受支持部署，无 Helm chart”。外层建议同时用 `NetworkPolicy`。
- **容器 / microVM 接入**：`nono proxy` 独立模式用于自带隔离的运行环境；`--connection-info <FILE>` 写入 JSON（权限 0600、原子 rename）：`port`、`env`（代理 URL、base URL、占位凭证）、`ca_pem`（启用拦截时的会话 CA PEM）、`ca_env`（应指向宿主侧 bundle 文件的环境变量名，供客户端改指到自己的 `ca_pem` 副本）。CA 可在多次运行间复用（`--proxy-ca-cert/--proxy-ca-key`）。
- **平台托管策略（商业平台能力，随客户端交付）**：`managed-policy-v2` 定义 `audit_only` / `advisory` / `enforced` 三种管理模式——`enforced` 下分配的策略包是唯一来源，每次启动都需新鲜验签的分配且拒绝本地 profile/授权/关闭审计；`advisory` 允许本地覆盖并记录来源。策略包 `nono-bundle-v1` 是 Sigstore Bundle v0.3（DSSE + in-toto Statement v1），ECDSA P-256 签名，信任公钥来自 enrollment 而非签名文件自身，列出所有文件的 SHA-256 清单，不依赖 Fulcio/Rekor。可选 profile 通过 `@platform/<selector>` 选择，选择是 advisory-only。
- **WSL2 限制**：代理策略默认拒绝运行（见 §2）；`--block-net` 可用。

**对 Aegress 的启示**：Aegress 已规划 mTLS gRPC 分块快照分发，比 nono 的签名 bundle 更重；nono 的 bundle 协议可作为边缘/离线或轻量部署的参考而非替代。`connection-info`、loopback 默认与拒绝开放代理非 loopback、`deny_loopback_destinations` 对远程客户端这几条可直接用于 Aegress 未来显式代理入口的设计。

## 8. 设计取舍与局限

1. **单机、单会话、单用户模型**：无集群控制面、CRD、多租户策略选择与 HA；每个代理会话独立持有 CA、策略、token 缓存和会话审批缓存。策略装载来自 profile 文件与 CLI 参数（平台托管为可选商业能力）。
2. **身份是会话级**：策略不按 workload identity 选择，也没有逐请求身份验签；session token 是本地信任边界，无法作为集群多租户的授权依据。
3. **凭证能力是“单主体”模型**：OAuth2 仅 `client_credentials`（含 SPIFFE JWT assertion）、OAuth 登录捕获与 AWS SigV4；没有 RFC 8693 token exchange、RFC 7523 通用 JWT bearer grant、SSO refresh token 轮换、WAG，也没有 DPoP / mTLS 绑定令牌等发送方约束；`TokenCache` 挂在路由上而非按身份隔离，刷新失败会返回 stale token。
4. **TLS 为每会话临时 CA + 会话内叶缓存**：适合短会话；没有跨进程共享 CA、轮换通知、有界 LRU（因 host 集合小）或大规模证书缓存。
5. **策略语言取舍**：path 使用 glob（`*`/`**`），host 前导 `*.` 匹配多层子域；表达力强但引入歧义处理与编译校验成本（`ambiguous_path` 因此而生）。Aegress 选择了更窄的段边界前缀与单标签通配。
6. **AI/Agent 语义**：无 MCP 工具级匹配、无 JSON-RPC 解析、无 LLM 语义处理；响应体改写只发生在 OAuth capture 的 token endpoint（有界缓冲）；其余响应流式透传。
7. **审批为本地/会话级**：terminal 或 webhook（含平台签名与 Unix socket），无跨会话持久授权、无集群级审批中心；企业上游代理的 `auth` 段尚未实现（配置即 502）。
8. **无指标端点**：只有 tracing 日志、内存审计缓冲与会话审计；没有面向长期多租户网关的 Prometheus 指标/配额体系。
9. **部署形态是 Pod 内工具**：无 Helm chart、无 admission webhook、无 CNP 生成；Kubernetes 示例未在真实集群验证（仓库 README 自述）。

## 9. 对 Aegress 的启示

### 9.1 建议直接吸收进 Aegress 实现/校验细则（v1 低成本、高收益）

| # | nono 做法 | 证据（nono） | Aegress 落点 | 建议 |
| --- | --- | --- | --- | --- |
| 1 | **歧义路径拒绝**：`;`、`\`、一次解码后残留 `%`、原始 `%2e`/`%2f`、控制字符在“判定依赖 path”时拒绝，专用 `endpoint_policy.ambiguous_path` 标签；仅全 `/**` 判定豁免；转发原始 path、匹配用归一化 path | `config.rs`：`normalize_path`、`path_is_ambiguous`、`refuses_ambiguous_path`、`ambiguous_path_denial`、`endpoint_rules_denial_cause`（修复 GHSA-8r33-hr9m-69wh） | 设计 02 §3.5、§3.3；设计 05 §3 | 引入同构歧义判定与审计标签，补齐 `;` 参数/残留 `%`/控制字符测试向量；保留 Aegress“转发归一化路径”的更严格做法 |
| 2 | **DNS 安全顺序与固定**：先 hostname 预检再解析（被拒 host 不泄漏 DNS 查询）；解析 IP 过云元数据 + link-local guard；只用预解析地址建连，DNS 解析器对未 pin host 直接拒绝；审批不能覆盖 guard | `filter.rs` `check_host` / `resolve_approved_host` / `guard`；`pool.rs` `PinnedResolver`；`net_filter.rs` `DENY_HOSTS` / `is_link_local` | 设计 02 §3.10；设计 03 §5；设计 01 凭证出站（IdP/JWKS） | 把 `resolveHost` 绑定与 CDP/IdP 出站统一套用 guard；全局硬拒绝表加入 `fd00:ec2::254`、IPv4-mapped link-local；明确被拒 host 不做 DNS |
| 3 | **上游 h2 探测与 ALPN 一致化**：缓存上游 h2 可用性后再对内 advertise；同 upstream 多路由 TLS 配置不一致则禁用 h2；需要读体的策略（AWS SigV4/operations/OAuth capture）强制 h1 | `server.rs` `h2_cache.get_or_probe`；`handle.rs` `select_h2_tls_connector_for_target`；`h2_forward.rs` | 设计 03 §3.3、§4 | 增加按 host:port 的有界 TTL h2 探测缓存，避免 h1-only 上游收到 h2 客户端；写清同上游多 TLS profile 的降级规则 |
| 4 | **WebSocket/Upgrade 白名单模型**：每路由 `upgrades[].path` 规范化路径匹配，空=拒绝；校验 `Sec-WebSocket-Accept`；剥离 `Host`/`Content-Length`/`Proxy-*`；30s 握手超时 | `config.rs` `WebSocketRuleConfig` / `CompiledUpgradeRules`；`tls_intercept/websocket.rs` | 设计 02 §3.5、Q13；设计 03 §3.3 | v1 保持 501；Phase 1.5 实现时采用该白名单与握手校验语义 |
| 5 | **严格解析与有界边界**：外层/内层头 64 KiB（431）；反向代理与拦截请求体 16 MiB（413）；OAuth 改写响应 16 MiB + 30s；拒绝 obs-fold/NUL/非法头；校验响应 framing；h2 128 流/2 MiB 流窗口/16 MiB 连接窗口/1 MiB 发送缓冲 | `server.rs` `MAX_HEADER_SIZE`；`reverse.rs` `MAX_REQUEST_BODY`；`http1.rs` `parse_header_fields` / `MAX_RESPONSE_BODY`；`h2_forward.rs` builder | 设计 03 §4、§8 | 把具体默认值与超限状态码补入“有界一切”表；仅对需读体的策略启用缓冲上限 |
| 6 | **连接活性与超时**：上游 TCP keepalive（30s/10s×3）+ Linux `TCP_USER_TIMEOUT=60s`；连接 30s；token 交换 30s；OAuth token 响应 64 KiB；错误体固定 JSON 不泄漏后端细节 | `upstream_socket.rs`；`oauth2.rs`；`capture.rs` `CAPTURE_FAILED_BODY` | 设计 03 §5、§8；设计 05 §3 | 透明拦截 `copy_bidirectional` 同样需要 keepalive/user-timeout；采纳超时默认值与固定错误体 |
| 7 | **显式代理入口与 `connection-info`**：`nono proxy` 默认 loopback、`--no-auth` 禁止非 loopback、远程客户端拒绝 loopback 目标、`connection-info` 输出 `port/env/ca_pem/ca_env` | `proxy_command.rs` `ConnectionInfo`；`docs/cli/features/networking.mdx` | 设计 00 §1.1（未来显式代理）、调研 01 §2.5 结语 | 为未注入负载提供可选显式代理端口与连接信息文件；写清开放代理拒绝规则 |
| 8 | **策略解释**：`nono why --host <URL>` / `--self` 离线给出判定与命中规则 | `docs/cli/usage/flags.mdx`、`docs/cli/features/profile-introspection.mdx` | 设计 02 §1；`aegressctl` | 为 `aegressctl` 规划等价的快照离线求值命令 |
| 9 | **phantom 形态兼容**：`phantom_format` 模板（如 `ghp_{}`）与三段式 JWT phantom（`alg:none`，签名段放 phantom），仅用于客户端本地结构校验；设置模板后拒绝裸 token | `config.rs` `phantom_format`；`jwt_phantom.rs` | 设计 01 §2.5 placeholder 模式；设计 02 §3.5 凭证注入 | placeholder 模式支持模板形态，转发前剥离模板；审计不记录占位值 |
| 10 | **TLS CA/证书运维细节**：加载既存 CA 校验 key-cert 绑定；叶证书有效期不超过 issuer；NotBefore 提前 1h；信任 bundle 顺序保留父 CA + 系统根 + 会话 CA；证书固定失败不降级；拦截前严格 407 同连接重试 | `tls_intercept/ca.rs` `from_existing` / `validate_key_cert_binding`；`bundle.rs`；`server.rs` 407 loop | 设计 03 §3.3；设计 04 CA/CSR | 在中间 CA 装载、轮换与叶缓存清空规则中吸收；显式代理入口采用 407 重试语义 |
| 11 | **审计拒绝类别与脱敏**：9 类有限枚举；记录 rule_label、operation/protocol、approval_backend、scrubbed upstream；4096 有界缓冲；secret registry 精确脱敏 | `audit.rs`；`secret_registry.rs` | 设计 03 §10.2；设计 05 §3 | 对齐枚举与字段；上游 URL 去 query/userinfo；注册已解析 secret 用于诊断/回放脱敏 |
| 12 | **禁止静默降级**：L7 路由握手/证书失败即断连审计；声明式路由 CONNECT 403 `connect_bypasses_l7`；同上游多路由歧义 403 | `tls_intercept/mod.rs` 设计约束；`handle.rs` `RouteSelection`；`server.rs` | 设计 05 §3 | 明确写入“TLS 阶段失败不得回退透传/无凭证转发”的契约 |

### 9.2 可作为 Phase 1.5/2 候选能力的参考原型

1. **`approve` 动作与会话级审批**：若 Aegress 未来为高危 MCP tool、新目的地或敏感操作引入人工/外部审批，可复用 nono 的完整语义——`deny → approve → allow → default` 顺序；“always” 只覆盖填实到第一个 `**` 的路径前缀 + 具体 method + host（+ operation）；凭证路由审批一次性；会话缓存 1024、并发 prompt 4、超时/错误/取消一律拒绝；`deny` 与元数据永不送审；审批后仍按原凭证规则注入；webhook/terminal/chain 后端与 Unix socket 防接管检查。Aegress 需把后端移出 Pod 会话（接到控制面或企业审批服务）并纳入多租户审计。
2. **AWS SigV4 凭证类型与操作级匹配**：直接移植 `aws_auth` 的关键约束——占位 access key ID/profile 选择、canonical host 与 partition/region 校验、受限通配 region、剥离客户端 auth 头后重签、不支持预签名 URL、警告返回凭证类操作；操作名按 Smithy 协议声明位置提取，无法解析统一落 `Unknown`，默认放行 + operations 时提示/拒绝 `Unknown`；需要读体的目标强制 h1 与 16 MiB 上限。该“从协议位置解析动作名再匹配”的模式与 MCP tool 匹配同构。
3. **OAuth 登录捕获（`oauth_capture`）**：面向拒绝使用 broker、必须在沙箱内自助跑 OAuth 登录的 agent。采用前需补齐 nono 未覆盖的：持久 phantom 映射的 KMS/信封加密与多租户隔离（nono 仅为 host-only 0600 JSON 明文）、吊销与审计、token endpoint 白名单与响应改写和 LLM/SSE 快速透传路径的严格隔离（仅匹配配置的 token endpoint 小 JSON 响应，其余流式不改写）。nono 的 fail-closed 兜底（配置 host 上意外 token 字段即断流）与 admitted consumers 机制值得保留。
4. **每路由 / 每身份限流**：`RouteRateLimiter` 的有界延迟 + 429 模型可直接移植为 Phase 1.5 的每路由限流，再扩到 per-identity；关键是桶空后的等待队列必须有界。
5. **平台签名策略包**：`nono-bundle-v1` + `managed-policy-v2` 可作为离线/边缘模式的轻量策略分发参考（Sigstore bundle + DSSE + in-toto，信任根来自 enrollment，`enforced` 每次启动新鲜验签、拒绝本地覆盖）。Aegress 的 mTLS gRPC 分块快照已覆盖在线场景，此协议仅在需要“可离线验证的策略文件”时参考。

### 9.3 需要保持 Aegress 自身设计、不宜照搬的点

- **OAuth2 刷新失败的 stale token grace**（`oauth2.rs` `get_or_refresh` 返回旧 token 仅告警）与 Aegress Q6 `maxStale=0` 冲突；保持过期即拒绝。
- **会话 token + OS 沙箱作为授权边界**是单机模型；Aegress 必须按请求验证域内身份（设计 01 的身份 JWT，或调研 02 的 Cilium identity / SPIFFE mTLS）并由身份选择策略（ADR-0003），不能退化为“能连到网关即具有统一权限”。
- **每会话临时 CA、无逐出叶缓存**适合短会话；Aegress 是长期驻留多租户 gateway，保持控制面签发的中间 CA + 有界 LRU/TTL 叶缓存 + 轮换清空（设计 03 §3.3）。
- **path glob 与多层 `*.` 通配**：Aegress 已确定段边界前缀 + 单标签通配（Q7/Q9），保持线性时间与可预测性；如未来增设 glob，必须同时引入 nono 的歧义路径防护与编译期校验。
- **按路由而非按身份的凭证缓存**：Aegress 必须按身份隔离 token 缓存与单写者刷新（设计 01 §2.4），不能复用 nono 的 `TokenCache` 结构。
- **本地会话级人工审批**：Aegress 如引入审批需挂接控制面/企业审批系统与持久审计，不照搬 terminal prompt 与会话内缓存。
- **响应改写**：Aegress 主路径保持 LLM/SSE 流式、不缓冲、不改写；OAuth 捕获若引入必须作为显式例外并与主路径隔离。
- **nono 缺失的能力仍是 Aegress 差异化**：MCP/JSON-RPC 工具级匹配、RFC 8693/7523/WAG 通用 token exchange、SSO refresh 单写者轮换、DPoP/mTLS 发送方约束、Cilium 协同与准入注入。

## 10. 与 Aegress 设计对照

| 维度 | nono | Aegress（本方案） |
| --- | --- | --- |
| 形态与范围 | 单机 / 单 Pod 的 Agent 运行时安全工具；supervisor 内进程级代理 | Kubernetes 原生 Agent 沙箱出口网关；Go 控制面 + 节点 DaemonSet 网关（数据面首选 agentgateway（Rust）、Envoy 对照，调研 02） |
| 流量接入 | 显式 HTTP(S) 代理（`HTTP_PROXY`、反向代理 base URL、独立 `nono proxy`） | Pod init iptables DNAT/REDIRECT 80/443 → 节点 DaemonSet 网关（443 SNI 现签叶证书 + TLS 终止，80 Host；默认无 redirector/PROXY v2，仅强制全量 L7 拦截时加轻量边车；调研 02） |
| 绕过防治 | Landlock + seccomp notify / Seatbelt `ProxyOnly`；不可强制则默认拒绝 | Cilium CNP 阻断沙箱除 DNS + 网关端口外的直连出口；Pod init iptables 纳管 80/443（调研 02）；L4 不依赖 L7 |
| 身份 | 会话 token + OS 沙箱；无 workload identity 策略选择 | 域内身份 JWT（bound SA token 默认，SPIFFE/OIDC 兼容；设计 01）+ 透明模式评估 Cilium identity / SPIFFE mTLS（调研 02，过渡期 Pod IP→SA 映射）；按身份选 `EgressPolicy` |
| 策略来源 | profile JSON / CLI / 可选签名平台 bundle；单会话本地 | Go 控制面编译版本化内容寻址块，mTLS gRPC 双向流增量推送 |
| 策略语言 | host 通配（`*`、`*.` 多层、整段 `*` 单层）；path glob（`*`/`**`）；method；AWS operations；四态 `deny/approve/allow/default` | host 精确/单标签通配；段边界 `pathPrefixes`；method；MCP method/tool；认证字段型 matcher（无 CEL/正则）；deny 优先 + default-deny + passthrough + audit |
| TLS | 全部所需路由在 gateway 内 MITM（每会话临时 CA）；其余不透明 CONNECT；固定失败不降级 | TLS 预检 `Reject/Inspect/Passthrough`；控制面签发中间 CA + 有界叶缓存；passthrough 需目标绑定 |
| 目标绑定 | 显式代理：先 host 过滤再解析，连接固定解析地址，不重新解析；`deny_loopback_destinations` 防 remote client 打本机 loopback | 443 以 SNI、80 以 Host 识别目标（调研 02）；passthrough/明文 HTTP 的 `destCIDRs` 或 `resolveHost` 绑定；上游不重新解析 |
| 凭证来源 | OS keyring、1P/Bitwarden/Apple Passwords、`env://`/`file://`/`cmd://`、OAuth2 CC、SPIFFE、AWS SigV4、OAuth capture | K8s CRD：Static Secret、OAuth2 CC、RFC 8693、RFC 7523、SSO refresh、WAG（实验）；PDP/CDP 分离 |
| 凭证注入 | phantom 替换，4 种注入位置（header/path/query/basic）；overwrite 语义；`redeem_phantoms` | overwrite 默认（剥离伪造头）+ placeholder 可选；按精确 host/前缀/method 绑定；`requireCredentials`；可选 DPoP/mTLS 发送方约束 |
| 发送方约束 | 无 DPoP/mTLS 绑定令牌 | provider 可选 `senderConstraint: none\|dpop\|mtls`，默认关闭、启用 fail-closed |
| 审批 | `approve` 四态 + terminal/webhook/chain；会话级作用域 | v1 不设人工审批（deny/allow/passthrough/audit）；可参考 §9.2 作为后续候选 |
| 限流 | 每路由 token bucket，有界延迟 → 429；仅 L7 可见流量 | v1 未包含；Landscape 将每身份限流列为后续扩展 |
| 审计 | 代理内存缓冲 → 会话 `audit-events.ndjson`（哈希链/Merkle，可选签名）；有界 4096 | 结构化审计事件（stdout/可选 OTLP）+ Prometheus 指标 + 分布指标；集群级审计留待实现 |
| 长期运行 | 单会话进程，随会话结束销毁 | 7×24 驻留节点网关；有界缓存/池/快照原子切换；剖析能力预留（设计 03 §10.4） |

## 11. 源码与文档索引（pinned commit `d51bd46`）

| 主题 | 路径（nono 仓库） |
| --- | --- |
| 代理模式总览与模块导出 | [`crates/nono-proxy/src/lib.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/lib.rs) |
| 配置类型、注入模式、端点策略与路径歧义 | [`crates/nono-proxy/src/config.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/config.rs)（`EndpointPolicyConfig`、`CompiledEndpointPolicy`、`normalize_path`、`path_is_ambiguous`、`is_proxy_denied_metadata_ip`） |
| 路由加载与 `requires_intercept` | [`crates/nono-proxy/src/route.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/route.rs) |
| Host 过滤与 DNS 重绑定防护 | [`crates/nono-proxy/src/filter.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/filter.rs)；[`crates/nono/src/net_filter.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono/src/net_filter.rs) |
| 监听分发、CONNECT 拦截决策、407 重试、限流接线 | [`crates/nono-proxy/src/server.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/server.rs) |
| CONNECT 隧道与 host 审批 | [`crates/nono-proxy/src/connect.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/connect.rs) |
| 反向代理、凭证注入、16 MiB 请求体上限 | [`crates/nono-proxy/src/reverse.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/reverse.rs) |
| 共享上游转发管线 | [`crates/nono-proxy/src/forward.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/forward.rs) |
| 上游连接池与 DNS pin | [`crates/nono-proxy/src/pool.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/pool.rs)；[`crates/nono-proxy/src/upstream_socket.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/upstream_socket.rs) |
| TLS 拦截：临时 CA、叶缓存、信任 bundle、h2、WebSocket | [`crates/nono-proxy/src/tls_intercept/mod.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/tls_intercept/mod.rs)（`ca.rs`、`cert_cache.rs`、`bundle.rs`、`handle.rs`、`http1.rs`、`h2_forward.rs`、`h2_probe.rs`、`websocket.rs`） |
| 凭证存储与加载 | [`crates/nono-proxy/src/credential.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/credential.rs)；[`crates/nono-proxy/src/capture.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/capture.rs)；[`crates/nono-proxy/src/token.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/token.rs) |
| OAuth2 token 缓存与 client assertion | [`crates/nono-proxy/src/oauth2.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/oauth2.rs)；[`crates/nono-proxy/src/auth.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/auth.rs)；[`crates/nono-proxy/src/spiffe.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/spiffe.rs) |
| OAuth 登录捕获 | [`crates/nono-proxy/src/oauth_capture/`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/oauth_capture)（`mod.rs`、`rewrite.rs`、`endpoint.rs`、`persist.rs`、`command_store.rs`）；[`crates/nono-proxy/src/jwt_phantom.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/jwt_phantom.rs) |
| AWS SigV4 与 operation 解析 | [`crates/nono-proxy/src/aws/`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/aws)（`mod.rs`、`route.rs`、`sign.rs`、`endpoint.rs`/`endpoints.rs`、`operation.rs`） |
| 限流 | [`crates/nono-proxy/src/rate_limit.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/rate_limit.rs) |
| 审批与端点审批 | [`crates/nono-proxy/src/approval.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/approval.rs)；[`crates/nono-proxy/src/endpoint_approval.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/endpoint_approval.rs) |
| 审计与 secret 注册表 | [`crates/nono-proxy/src/audit.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/audit.rs)；[`crates/nono-proxy/src/secret_registry.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-proxy/src/secret_registry.rs) |
| 内核沙箱与 `ProxyOnly` | [`crates/nono/src/sandbox/linux.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono/src/sandbox/linux.rs)；[`crates/nono/src/sandbox/macos.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono/src/sandbox/macos.rs) |
| 独立代理与 `connection-info` | [`crates/nono-cli/src/proxy_command.rs`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-cli/src/proxy_command.rs)；[`docs/cli/features/networking.mdx`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/docs/cli/features/networking.mdx) |
| 内置 network profile 与凭证路由表 | [`crates/nono-cli/data/network-policy.json`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-cli/data/network-policy.json) |
| Profile 权威指南（合并语义、命令级代理） | [`crates/nono-cli/data/profile-authoring-guide.md`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/crates/nono-cli/data/profile-authoring-guide.md) |
| 功能文档 | [`docs/cli/features/credential-injection.mdx`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/docs/cli/features/credential-injection.mdx)、[`sandboxed-oauth-logins.mdx`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/docs/cli/features/sandboxed-oauth-logins.mdx)、[`spiffe.mdx`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/docs/cli/features/spiffe.mdx)、[`audit.mdx`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/docs/cli/features/audit.mdx) |
| 安全模型、WSL2、Kubernetes | [`docs/cli/internals/security-model.mdx`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/docs/cli/internals/security-model.mdx)、[`wsl2.mdx`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/docs/cli/internals/wsl2.mdx)、[`docs/cli/operations/kubernetes.mdx`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/docs/cli/operations/kubernetes.mdx)、[`deploy/kubernetes/`](https://github.com/nolabs-ai/nono/tree/d51bd46bab3f1970b79caa21f3563ba2ec71da08/deploy/kubernetes) |
| 协议：审批 webhook、托管策略、签名 bundle | [`docs/protocols/approval-webhook-v1.md`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/docs/protocols/approval-webhook-v1.md)、[`managed-policy-v2.md`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/docs/protocols/managed-policy-v2.md)、[`nono-bundle-v1.md`](https://github.com/nolabs-ai/nono/blob/d51bd46bab3f1970b79caa21f3563ba2ec71da08/docs/protocols/nono-bundle-v1.md) |

## 12. 参考链接

- 项目主页：https://github.com/nolabs-ai/nono
- 产品文档站：https://nono.sh/docs （仓库源码对应 `docs/cli/`）
- 网络访问与独立代理：https://github.com/nolabs-ai/nono/blob/main/docs/cli/features/networking.mdx
- 凭证注入（phantom、OAuth2、SPIFFE、AWS SigV4、OAuth capture）：https://github.com/nolabs-ai/nono/blob/main/docs/cli/features/credential-injection.mdx
- 沙箱内 OAuth 登录：https://github.com/nolabs-ai/nono/blob/main/docs/cli/features/sandboxed-oauth-logins.mdx
- 审批 webhook 协议：https://github.com/nolabs-ai/nono/blob/main/docs/protocols/approval-webhook-v1.md
- 托管策略与签名 bundle：https://github.com/nolabs-ai/nono/blob/main/docs/protocols/managed-policy-v2.md 、https://github.com/nolabs-ai/nono/blob/main/docs/protocols/nono-bundle-v1.md
- NEP-0010（会话录屏与 secret registry 来源）：https://github.com/nolabs-ai/nono/blob/main/neps/0010-session-terminal-capture.md
