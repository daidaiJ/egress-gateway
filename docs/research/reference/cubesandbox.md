# 参考原型：CubeSandbox — CubeVS eBPF 与 CubeEgress 透明代理

> 所属专题：[参考原型专题索引](README.md)。调研对象：[TencentCloud/CubeSandbox](https://github.com/TencentCloud/CubeSandbox)（Apache-2.0，第三方组件除外）。快照 commit `b0cb80efc6152e7fb7628b8b22239098a8589e63`（2027-01-02），调研日期 2027-01-02。
>
> 事实来源：`CubeNet/cubevs/`（CubeVS eBPF 数据面 Go 管理面与 map 定义）、`CubeEgress/`（OpenResty + Lua 透明代理）、`Cubelet/network/runtime/`（策略编程适配器）、`docs/guide/network-policy.md` 等文档。文中路径均可在该 commit 核对；设计推论统一标注为「**对 Aegress 的启示**」。

## 0. 结论摘要

CubeSandbox 是面向 AI Agent 的高并发微虚机沙箱平台。其出口设计由两层构成：**CubeVS eBPF** 负责 L3/L4 放行与阻断（LPM 表 + 每包先判的全局 deny），**CubeEgress** 以 OpenResty + Lua 做透明代理，在 TPROXY 拦截后执行 L7 first-match-wins 规则、按 SNI 现签叶证书、静态 header 注入、JSONL 审计与 Prometheus 指标。

对 Aegress 最有参考价值的是：**eBPF map 的分层与全局 deny 的会话撤销能力**、**DNS 学习型放行与“Cubelet 硬依赖”的取舍**、**L7 与 sticky L3 回退的边界说明**（共享 IP 上 L7 不构成身份边界）、**注入闸门（Host==SNI）与审计 redactor 的具体规则**，以及**表项配额与策略整体替换**的工程约束。CubeSandbox 默认放行、按源 IP 识别身份、仅静态 header 注入，这些与 Aegress 的定位差异明显，专题在 §9.3 列出不宜照搬项。

## 1. 定位与总体架构

CubeSandbox 仓库包含 CubeAPI、CubeMaster、Cubelet、CubeNet（CubeVS）、CubeEgress、CubeProxy、CubeShim 等组件；网络策略入口为 `docs/guide/network-policy.md`，数据面位于 `CubeNet/cubevs` 与 `CubeEgress`。

```mermaid
flowchart LR
  subgraph Guest["沙箱微虚机"]
    APP["应用进程"]
  end
  APP -->|"TCP / UDP / IP"| CVS["CubeVS eBPF（from_cube）<br/>global_deny_out → L3 allow/deny<br/>DNS 学习 dns_allow"]
  CVS -->|"L7 目标：skb->mark + TPROXY"| EG["CubeEgress（OpenResty + Lua）<br/>:8080 / :8443 · IP_TRANSPARENT<br/>first-match L7 规则 · SNI 现签证书 · 静态 header 注入"]
  EG -->|"重新发起 TLS（原目的）"| UP["上游 API"]
  CVS -->|"普通 NAT / 会话"| UP
  CUBELET["Cubelet network runtime<br/>策略编译与 map 编程<br/>（DNS 学习应答写 map 后注入）"] -.-> CVS
  CUBELET -.-> EG
  CVS -.->|"ingress_sessions：sticky L3 verdict"| EG
```

| 组件 | 路径 | 职责 |
| --- | --- | --- |
| CubeVS eBPF | `CubeNet/cubevs/`（`cubevs.go`、`netpolicy.go`、`policy_manager.go`、`domain_rules.go`、`dns_learn.go`、`l7_rows.go`、`global_policy.go`、`globalegress/`） | from_cube / from_world / from_envoy 路径、LPM map 管理、DNS 学习、全局/算子级 deny、L7 mark 与回退判定 |
| CubeEgress | `CubeEgress/lua/` + `CubeEgress/nginx.conf` | TPROXY 监听、L7 规则求值、证书签发、注入、审计、指标、管理面 |
| Cubelet 适配 | `Cubelet/network/runtime/`（`cubevs_adapter.go`、`cubeegress_adapter.go`、`policy_builder.go`、`cubeegress/`） | 把策略编译并编程到 CubeVS 与 CubeEgress；DNS 学习结果的写回与注入 |
| 策略文档 | `docs/guide/network-policy.md`、`network-hardening.md`、`network-metrics.md`、`https-and-domain.md` | 配置字段、控制面合并与编程流程、放行/阻断语义、观测与排障 |

## 2. 绕过防治与信任边界

### 2.1 CubeVS 的 map 分层

CubeVS 对 from_cube、from_world、from_envoy 三类路径使用不同判定；出口相关的 LPM map 包括：

| map | 用途 | 粒度 |
| --- | --- | --- |
| `allow_out_v3` | 允许出站，带 L7 标记 | `/58`（L7 标记）、`/56`（端口限定）、`/32`（主机） |
| `deny_out` | 拒绝出站 | 仅 IP / CIDR |
| `global_deny_out` | 每包最先判定，覆盖一切；策略更新时可撤销已建立的会话 | 全局/算子级 |
| `operator_allow_out` | 算子级放行 | 见实现 |
| `dns_allow` | DNS 学习得到的临时放行地址 | 与域名学习配合 |

判定规则：

- **默认放行动作**：`allow_internet_access` 默认允许出站；设为 `false` 时安装 `0.0.0.0/0` 的 deny 条目。
- **allow 先于 deny**：常规 `allow_out_v3` 判定先于 `deny_out`；`global_deny_out` 在每包最前判定，覆盖一切并可在更新时撤销已建会话。
- **仅 IPv4**：当前实现围绕 IPv4；文档示例与 map 布局均按 IPv4 描述。
- **L7 仅 TCP**：UDP/QUIC 需要普通 `allow_out` 放行；L7 规则不覆盖 UDP。

### 2.2 DNS 学习型放行

- CubeSandbox **不做 NXDOMAIN 过滤**；DNS 路径改为跟踪 A 查询并学习临时 IP 放行（带 TTL；未决应答约 10s 窗口）。
- 正向应答在写回 `dns_allow` map 前被扣留，由 **Cubelet** 写 map 后再注入应答——Cubelet 是硬依赖。
- 仅处理 IPv4 A 记录；DNS 学习包含 DNS server IP 检查。
- 表项限额：8192 / 8192 / 1024 / 512 等（见 `docs/guide/network-policy.md` 的 Entry limits），每个 host 最多 8 个 L7 端口元组。

### 2.3 身份边界与 L7 局限（文档显式声明）

- **共享 IP 上的非 L7 请求回退到 sticky L3 verdict**：记录在 `ingress_sessions`，仅在 `policy_version` 变化时重判。
- **Guest 可自行设置 SNI/Host**：因此 **L7 规则不构成未命名身份的出口边界**；在没有 workload 身份时，L7 只能约束善意客户端，不能证明请求来自哪个负载。
- **字面 IP 不作为 L7 target**，除非规则显式点名。
- CubeEgress 以 root + `CAP_SYS_ADMIN` + seccomp 运行，并只读挂载 `bpffs` 子目录；支持自定义 Lua 扩展。

**对 Aegress 的启示**：CubeSandbox 明确写出“guest 可自设 SNI/Host，L7 不是未命名身份的边界”，直接印证 Aegress 的域内身份 JWT + 本地验签 + 按身份选策略（设计 01 §1、ADR-0003）或透明模式下 Cilium identity / SPIFFE mTLS（调研 02）是必要前提。其 `global_deny_out` 的“每包最先 + 可撤销已建会话”对应 Aegress/Cilium 的硬阻断语义（metadata、loopback、link-local）不得被任何 L7 allow 覆盖（设计 02 §3.10、设计 05 §3）。`ingress_sessions` + `policy_version` 的重判模型则提示 Aegress：策略快照版本变化时，应以明确语义处理在途/复用的 L3 判定与连接。

## 3. 数据面：TPROXY 透明代理与证书签发

- **拦截路径**：CubeVS 对命中的 L7 目标设置 `skb->mark` 并将流量 TPROXY 到主机的 CubeEgress；CubeEgress 以 `IP_TRANSPARENT` socket 接受连接并还原原始目的地址。
- **监听端口**：8080 / 8443（直连与 TLS 入口）；主机 TPROXY 需要内核 ≥ 5.4.259（见仓库内核要求/补丁 `CubeEgress/openresty/`）。
- **证书**：CubeEgress 按 SNI 现签叶证书；根 CA 烘进模板并通过 `NODE_EXTRA_CA_CERTS` 等环境变量注入沙箱信任。`CubeEgress/lua/cert_signer.lua` 负责签发。
- **策略更新语义**：策略更新为**整份替换**；跨平面更新**非事务**：先更新 CubeEgress，再更新 CubeVS，最后持久化；实现保证组合结果不会比目标策略更宽松。
- **Bpf session 衔接**：`CubeEgress/lua/bpf_session.lua` 与 CubeVS 的 session 状态配合，处理 L7 放行与 L3 verdict 的 sticky 关系。
- **路由感知**：可选 `cube-router` 参与路由感知决策。
- **扩展方式**：CubeEgress 支持自定义 Lua 扩展（`CubeEgress/lua/`）。

**对 Aegress 的启示**：Aegress 的拦截点由 Pod init iptables（80/443 DNAT）与 Cilium CNP 决定，网关按 SNI/Host 识别目标（调研 02），无需在网关叠加 TPROXY/eBPF；可吸收的是“策略快照整份替换 + 版本化重判”的确定性语义。CubeEgress 的“跨平面非事务、组合不更宽松”说明双层数据面容易出现中间态，Aegress 用单一快照原子切换（设计 03 §11）可避免该问题。

## 4. 策略模型

### 4.1 L3/L4 字段

`docs/guide/network-policy.md` 定义：

- `allow_out`：目标 IP/CIDR，可选端口/协议限定条目（port- and protocol-scoped entries）。
- `deny_out`：仅 IP/CIDR。
- `rules`：L7 规则列表，支持 catch-all `*`。
- `allow_internet_access`：布尔开关；`false` 时安装 `0.0.0.0/0` deny。

### 4.2 L7 规则

- **求值顺序**：first-match-wins。
- **匹配字段**：`scheme`、`port`、`sni`、`host`、`method`、`path`，多字段为 AND 关系。
- **路径匹配**：仅支持末尾 `*` 的前缀匹配（`port_scheme.lua`、`policy.lua`）。
- **动作**：`deny` 直接返回 403 且不触达上游；`allow` 放行并可选注入。
- **端口缺省**：allow 省略 `port` 只匹配 80/443；deny 省略 `port` 表示端口无关。
- **L3 与 L7 的关系**：L7 仅在 TCP 上生效；命中 L3 allow 但无 L7 目标的请求走普通路径；共享 IP 上非 L7 请求回退 sticky L3 verdict；字面 IP 默认不是 L7 target，除非规则显式点名。

### 4.3 DNS 策略

- 文档 `docs/guide/network-policy.md` 的 “DNS domain allow-listing and learning” 描述 `dns_allow` map 布局、查询/应答路径与 reaping。
- 默认 DNS 查询与普通流量一致参与 allow/deny 判定；域名放行依赖学习到的 A 记录；未命中则按 IP 规则处理。

**对 Aegress 的启示**：CubeSandbox 的 L7 语义刻意保持窄而线性（first-match + 末尾 `*`），与 Aegress 拒绝正则/glob 的选择（设计 02 §3.3、Q9）一致。Aegress 可吸收“allow 缺省端口只匹配 80/443、deny 缺省端口端口无关”这类防误配默认值，写入校验规则；L7 规则命中 403 不触达上游的契约应保持；DNS 学习方案在 Aegress 中由 `resolveHost` + 目标绑定（设计 02 §3.10）承担，不引入控制面对 Cubelet 式逐应答写回的依赖。

## 5. 身份与凭证

### 5.1 身份

CubeSandbox 以**源 IP** 识别沙箱，不引入 workload 身份；L7 只作为在 L3 放行之上的附加约束。共享 IP 场景依赖 sticky L3 verdict，并在文档中明确 L7 不是身份边界。

### 5.2 静态 header 注入与闸门

- **仅静态 header + 内联 secret**：支持 `${SECRET}` 模板替换；未提供占位符替换（path/query/body）、凭证交换、OAuth 刷新或动态凭证经纪。
- **仅 allow 动作生效**：注入仅对 `action.allow=true` 的规则生效。
- **闸门 G1–G8**：一组注入前置检查；其中 HTTPS 场景要求 **Host==SNI**，不满足时不注入并记录 `security_event`；不匹配的注入直接丢弃。
- **响应脱敏**：`CubeEgress/lua/redactor.lua` 处理审计脱敏，并对注入的 secret 做脱敏。

**对 Aegress 的启示**：`Host==SNI` 闸门与 OpenSandbox/CubeSandbox 都把“请求头与 TLS 名称一致性”作为注入前置条件；Aegress 设计 02 §3.10 的目标绑定与 Host/SNI 校验应写入注入 hook，并在不一致时记录 security 审计事件。凭证能力方面，CubeSandbox 仅覆盖静态 secret 注入，Aegress 的 `CredentialProvider/CredentialSet/CredentialRuleSet` 与 token exchange 仍是差异化（设计 01 §2）。

## 6. 审计与可观测

- **审计日志**：JSONL 文件 `/data/log/cube-egress/access.jsonl`，事件类型包括 `http_request`、`security_event`、`tls_handshake`。
- **审计级别**：`none` / `metadata`（默认）/ `full`（预留）。
- **redactor 规则**（`CubeEgress/lua/redactor.lua`）：
  - header 名称含 `token`、`secret`、`key`、`password`、`credential`、`auth` 等片段时脱敏；
  - `Authorization` 只保留 scheme；
  - `Cookie` 只保留名称；
  - JSON body 递归脱敏；
  - 注入的 secret 做脱敏。
- **Prometheus 指标**：`/metrics` 位于 `:9091` loopback 管理端口；Pod-network 模式下为 `:19091`（`lua/metrics.lua`、`admin.lua`；文档 `docs/guide/network-metrics.md`）。
- **安全事件**：Host!=SNI 等注入闸门违规记录为 `security_event`。

**对 Aegress 的启示**：redactor 的具体规则（header 名称片段、Authorization 仅保留 scheme、Cookie 仅保留名、JSON body 递归）可直接并入设计 03 §10.2 的脱敏测试用例；审计分级 `none/metadata/full` 可作为审计级别配置参考；管理端口只监听 loopback（`:9091`）的做法与设计 03 §10.3 的 Admin 端点隔离一致。

## 7. 部署、接入与管理面

- **控制面流程**（`network-policy.md`）：CubeAPI 映射与转发 → CubeMaster 模板合并 → Cubelet 内嵌网络运行时提取 CubeVS targets → CubeVS map 编程；CubeEgress 同步下发 L7 策略。
- **特权要求**：CubeEgress 以 root + `CAP_SYS_ADMIN` + seccomp 运行，`bpffs` 子目录只读；启动脚本 `CubeEgress/scripts/cube-egress-iptables-init.sh` 负责 TPROXY 所需的 iptables 初始化；TProxy 补丁在 `CubeEgress/openresty/`。
- **更新**：整份替换；跨平面非事务（CubeEgress → CubeVS → 持久化），组合不更宽松；已建连接的处理规则见 `network-policy.md` 的 “What happens to connections that are already open”。
- **可选项**：`cube-router` 路由感知；自定义 Lua 扩展。

## 8. 设计取舍与局限

1. **默认放行**：`allow_internet_access` 默认允许互联网访问，依赖用户显式关闭；与 Aegress default-deny 取向相反。
2. **仅 IPv4**，`deny_out` 仅支持 IP/CIDR；L7 仅 TCP，UDP/QUIC 需普通 `allow_out`。
3. **身份粒度是源 IP**：共享 IP 上依赖 sticky L3 verdict；文档自述 L7 不是未命名身份的出口边界。
4. **凭证能力有限**：只有静态 header + 内联 secret 与 `${SECRET}` 模板；没有占位替换、token exchange、OAuth 刷新、按身份缓存与审计级凭证治理。
5. **Cubelet 硬依赖**：DNS 学习的正向应答要等 Cubelet 写 map 后再注入；控制面/组件异常会影响 DNS 应答路径。
6. **跨平面非事务**：CubeEgress 与 CubeVS 分步更新，靠“组合不更宽松”兜底。
7. **高特权进程 + Lua 扩展**：root + `CAP_SYS_ADMIN` + seccomp，且允许自定义 Lua 扩展，运维与安全审计面较大。
8. **本次调研范围未见人工审批与按身份限流设计**。

## 9. 对 Aegress 的启示

### 9.1 建议直接吸收进 Aegress 实现 / 校验细则

| # | CubeSandbox 做法 | 证据（CubeSandbox） | Aegress 落点 | 建议 |
| --- | --- | --- | --- | --- |
| 1 | **每包先判的全局 deny 且可撤销已建会话** | `CubeNet/cubevs/global_policy.go`、`globalegress/policy.go`；`network-policy.md` | 设计 02 §3.10；设计 05 §3；Cilium CNP | 明确 metadata/loopback/link-local 硬阻断不可被 L7 allow 覆盖；Cilium CNP 更新时同步切断相关已有会话 |
| 2 | **L7 不是未命名身份的边界** | `network-policy.md` “Which traffic reaches CubeEgress” | 设计 01 §1；设计 02 §3.10 | 把“SNI/Host 可由客户端伪造，必须由身份 JWT 选策略 + 目标绑定”写成威胁模型与校验项 |
| 3 | **HTTPS 注入要求 Host==SNI，违规记 security_event** | `CubeEgress/lua/access_phase.lua`、`policy.lua`、`audit.lua` | 设计 02 §3.10；设计 03 §10.2 | 注入前强制 Host/SNI 一致；不一致时拒绝注入并记录高危审计事件 |
| 4 | **字面 IP 默认不是 L7 target，除非规则点名** | `network-policy.md`；`l7_rows.go` | 设计 02 §3.3/§3.10；Q16 | 域名策略不接受裸 IP 目标；原始 TCP/CIDR 规则必须显式点名并携带 `destCIDRs` |
| 5 | **allow 缺省端口仅 80/443；deny 缺省端口端口无关** | `CubeEgress/lua/port_scheme.lua`、`policy.lua` | 设计 02 §3.3；控制面默认值校验 | 在校验器拒绝显式缺省 port 的 allow 规则，避免误放行全部端口；deny 采用端口无关语义 |
| 6 | **审计 redactor 细则** | `CubeEgress/lua/redactor.lua`；`audit.lua` | 设计 03 §10.2；设计 05 §3 | 引入 header 名称片段黑名单（token/secret/key/password/credential/auth）、Authorization 仅留 scheme、Cookie 仅留名、JSON body 递归脱敏、注入 secret 脱敏的测试集 |
| 7 | **审计分级 none / metadata / full** | `audit.lua`；`docs/guide/network-policy.md` 观测章节 | 设计 03 §10.2；设计 05 §3 | 为审计配置增加级别开关，默认 metadata，full 明确标注高开销/预留 |
| 8 | **管理端口 loopback 隔离** | `CubeEgress/lua/admin.lua`、`metrics.lua`；`network-metrics.md` | 设计 03 §10.3 | Admin 端点只监听 loopback 或集群内可控地址，指标端口与数据面端口分离 |
| 9 | **策略整份替换 + 原子版本化重判** | `docs/guide/network-policy.md` 更新章节；`policy_manager.go` | 设计 03 §11 | 沿用快照整份替换；避免跨平面非事务中间态 |
| 10 | **表项配额与每 host 8 个 L7 端口元组** | `network-policy.md` Entry limits；`l7_rows.go` | 设计 03 §8（有界一切） | 在编译期与数据面设定策略表项/端口元组/连接状态上限，超出时拒绝编译或告警 |
| 11 | **L7 deny 返回 403 且不触达上游** | `CubeEgress/lua/access_phase.lua` | 设计 02 §3.4；设计 03 §4 | 保持 deny 在转发前短路；审计记录拒绝原因且不保留敏感输入 |

### 9.2 可作为 Phase 1.5/2 候选能力的参考原型

1. **全局/算子级急停 deny（`global_deny_out`）与已建会话撤销**：Aegress 可在控制面规划全局阻断开关，并通过快照下发到 gateway，同时配合 Cilium 更新切断在途连接；适用于安全事件应急响应。
2. **DNS 学习型放行**：对于 CDN/动态 IP 场景，CubeSandbox 的“查询跟踪 + TTL + pending + reaping”可作为 Aegress 未来动态目标解析的参考，但需补齐身份绑定与策略一致性；Aegress v1 继续使用 `resolveHost` 与 `destCIDRs` 绑定。
3. **审计级别与 redactor 组件化**：把脱敏规则库独立为 `aegress-common` 的共享模块，供审计、诊断与回放复用。
4. **路由感知 egress**：可选 `cube-router` 的路由感知思路在多出口 / 多 gateway 场景下可参考，与 Aegress 的 `node` / `service` 两种模式及未来分片策略对照。

### 9.3 需要保持 Aegress 自身设计、不宜照搬的点

- **默认放行互联网访问**：与 Aegress deny 优先 + default-deny（ADR-0005、设计 02 §3.2）冲突，保持 Aegress 语义。
- **源 IP 身份**：Aegress 使用域内身份 JWT 与本地 JWKS 验签（设计 01 §1），或透明模式下的 Cilium identity / SPIFFE mTLS（调研 02），不把 L7 规则建立在源 IP 或可伪造 SNI/Host 上。
- **仅静态 header 注入**：Aegress 的凭证经纪是核心能力（Provider/Set/RuleSet、RFC 8693/7523、OAuth2、SSO refresh、发送方约束），保持完整 CDP 模型。
- **OpenResty + Lua 数据面与自定义 Lua 扩展**：Aegress 数据面拒绝加载 Lua/JS/WASM 用户代码（ADR-0002、设计 03 §9；底座评估 agentgateway（Rust）/ Envoy）。
- **高特权 CubeEgress（root + CAP_SYS_ADMIN）**：Aegress 将 iptables 放在 Pod init 容器，节点网关按最小权限运行（调研 02、设计 05 §3）。
- **仅 IPv4 与 `deny_out` 仅 IP/CIDR**：Aegress 的 host/路径/CIDR 模型同时覆盖 IPv4/IPv6（按 Kubernetes 双栈规划）。
- **跨平面非事务更新**：Aegress 使用控制面编译的原子快照切换（设计 03 §11），不复制分步更新中间态。
- **DNS 学习的组件硬依赖**：Aegress 控制面快照与数据面解耦，避免逐 DNS 应答依赖某个控制面组件。

## 10. 与 Aegress 设计对照

| 维度 | CubeSandbox | Aegress（本方案） |
| --- | --- | --- |
| 形态与范围 | 微虚机沙箱平台；CubeVS eBPF + CubeEgress OpenResty/Lua | Kubernetes 原生 Agent 沙箱出口网关；Go 控制面 + 节点 DaemonSet 网关（数据面首选 agentgateway（Rust）、Envoy 对照，调研 02） |
| 流量接入 | eBPF mark + host TPROXY 到 8080/8443 | Pod init iptables DNAT/REDIRECT 80/443 → 节点 DaemonSet 网关（443 SNI 现签叶证书 + TLS 终止，80 Host；默认无 redirector/PROXY v2，仅强制全量 L7 拦截时加轻量边车；调研 02） |
| 绕过防治 | eBPF 每包判定；`allow_internet_access=false` 才装 `0.0.0.0/0` deny；L7 仅 TCP | Cilium CNP 阻断沙箱除 DNS + 网关端口外的直连出口；Pod init iptables 纳管 80/443（调研 02）；TLS 预检 Reject/Inspect/Passthrough |
| 身份 | 源 IP；共享 IP 回退 sticky L3 verdict；L7 非身份边界 | 域内身份 JWT（bound SA token 默认，SPIFFE/OIDC 兼容；设计 01）+ 透明模式评估 Cilium identity / SPIFFE mTLS（调研 02，过渡期 Pod IP→SA 映射） |
| 策略来源 | CubeAPI → CubeMaster 模板合并 → Cubelet 编程；整份替换 | Go 控制面编译内容寻址块版本化快照；mTLS gRPC 双向流增量推送 |
| 策略语言 | L3 `allow_out`/`deny_out`；L7 first-match（scheme/port/sni/host/method/path；末尾 `*`） | 无序 deny 优先 + default-deny + audit；host 精确/单标签通配、段边界前缀、method、MCP tool |
| TLS | 按 SNI 现签叶证书；根 CA 烘进模板 | 控制面中间 CA + 有界叶缓存；目标绑定硬化；passthrough 需目标绑定 |
| 凭证 | 静态 header + 内联 secret，`${SECRET}` 模板，仅 allow 生效；Host==SNI 闸门 | Provider → Set → RuleSet；Static Secret、OAuth2 CC、RFC 8693/7523、SSO refresh、WAG（实验）；overwrite + placeholder |
| 发送方约束 | 无 | provider 可选 `senderConstraint: none\|dpop\|mtls`，默认关闭、启用 fail-closed |
| 审计与指标 | JSONL access.jsonl（3 类事件、级别、redactor）+ Prometheus `:9091` loopback | 结构化审计事件（stdout/OTLP）+ Prometheus 指标 + 分布指标；Admin `:15090` |
| 长期运行 | OpenResty/Lua，root + CAP_SYS_ADMIN；配额与整份替换 | 节点网关数据面（agentgateway/Envoy 评估）；无 WASM/CEL/脚本；全链路有界 + 快照原子切换 |

## 11. 源码与文档索引（pinned commit `b0cb80e`）

| 主题 | 路径（CubeSandbox 仓库） |
| --- | --- |
| 出口网络策略权威文档 | [`docs/guide/network-policy.md`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/docs/guide/network-policy.md)、[`network-hardening.md`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/docs/guide/network-hardening.md)、[`network-metrics.md`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/docs/guide/network-metrics.md)、[`https-and-domain.md`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/docs/guide/https-and-domain.md) |
| CubeVS 主逻辑与 map | [`CubeNet/cubevs/cubevs.go`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeNet/cubevs/cubevs.go)、[`netpolicy.go`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeNet/cubevs/netpolicy.go)、[`policy_manager.go`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeNet/cubevs/policy_manager.go)、[`map.go`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeNet/cubevs/map.go) |
| 域名规则与 DNS 学习 | [`domain_rules.go`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeNet/cubevs/domain_rules.go)、[`dns_learn.go`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeNet/cubevs/dns_learn.go)、[`dns_parser.go`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeNet/cubevs/dns_parser.go) |
| L7 标记与全局策略 | [`l7_rows.go`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeNet/cubevs/l7_rows.go)、[`global_policy.go`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeNet/cubevs/global_policy.go)、[`globalegress/policy.go`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeNet/cubevs/globalegress/policy.go) |
| Cubelet 策略编程与适配 | [`Cubelet/network/runtime/policy_builder.go`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/Cubelet/network/runtime/policy_builder.go)、[`cubevs_adapter.go`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/Cubelet/network/runtime/cubevs_adapter.go)、[`cubeegress_adapter.go`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/Cubelet/network/runtime/cubeegress_adapter.go)、[`cubeegress/`](https://github.com/TencentCloud/CubeSandbox/tree/b0cb80efc6152e7fb7628b8b22239098a8589e63/Cubelet/network/runtime/cubeegress) |
| CubeEgress 配置与启动 | [`CubeEgress/nginx.conf`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeEgress/nginx.conf)、[`scripts/cube-egress-iptables-init.sh`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeEgress/scripts/cube-egress-iptables-init.sh)、[`CubeEgress/openresty/`](https://github.com/TencentCloud/CubeSandbox/tree/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeEgress/openresty)（TPROXY 补丁） |
| CubeEgress L7 求值与注入 | [`CubeEgress/lua/access_phase.lua`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeEgress/lua/access_phase.lua)、[`policy.lua`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeEgress/lua/policy.lua)、[`port_scheme.lua`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeEgress/lua/port_scheme.lua)、[`bpf_session.lua`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeEgress/lua/bpf_session.lua) |
| CubeEgress 证书签发 | [`CubeEgress/lua/cert_signer.lua`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeEgress/lua/cert_signer.lua)、[`CubeEgress/gen-ca.sh`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeEgress/gen-ca.sh) |
| CubeEgress 审计与指标 | [`CubeEgress/lua/audit.lua`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeEgress/lua/audit.lua)、[`redactor.lua`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeEgress/lua/redactor.lua)、[`metrics.lua`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeEgress/lua/metrics.lua)、[`admin.lua`](https://github.com/TencentCloud/CubeSandbox/blob/b0cb80efc6152e7fb7628b8b22239098a8589e63/CubeEgress/lua/admin.lua) |

## 12. 参考链接

- 项目主页：https://github.com/TencentCloud/CubeSandbox
- 出口网络策略：https://github.com/TencentCloud/CubeSandbox/blob/main/docs/guide/network-policy.md
- 网络加固：https://github.com/TencentCloud/CubeSandbox/blob/main/docs/guide/network-hardening.md
- 网络指标与排障：https://github.com/TencentCloud/CubeSandbox/blob/main/docs/guide/network-metrics.md
- HTTPS 与域名：https://github.com/TencentCloud/CubeSandbox/blob/main/docs/guide/https-and-domain.md
