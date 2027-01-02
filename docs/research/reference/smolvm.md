# 参考原型：smolvm — Mediated Egress、外部 Decider 与带 NameConstraints 的凭证替换

> 所属专题：[参考原型专题索引](README.md)。调研对象：[smol-machines/smolvm](https://github.com/smol-machines/smolvm)（Apache-2.0，Rust）。快照 commit `80d8b85f733da2db8fa4d7e4155fea7a5b2594b4`（2027-01-02），调研日期 2027-01-02。
>
> 事实来源：`docs/mediated-egress.md`、`docs/credential-substitution.md`、`docs/security-model.md`、`docs/named-networks.md`、`docs/kubernetes.md`、`docs/limitations.md`，以及 `crates/smolvm-credentials/`、`crates/smolvm-network/`、`crates/smolvm-protocol/`。文中路径均可在该 commit 核对；设计推论统一标注为「**对 Aegress 的启示**」。

## 0. 结论摘要

smolvm 是面向 Linux KVM 与 Apple Silicon 的 microVM 平台。其出口设计包含三条线：

1. **Mediated egress**：宿主 virtio-net 网关在建立上游连接前，把每个 guest TCP 流的身份、目的地址与至多 8 KiB 首包交给 loopback decider（协议 `SMOLMEG2`）；decider 返回 `allow direct` / `deny` / `redirect`。另有外部 host interceptor 协议 `SMOLICPT` 重定向所有已准入出站 TCP。
2. **有序 L4 规则**：`egressRules` 按 `transport/cidr/ports/action` 顺序求值，first-match；受保护地址底线优先于规则；UDP/ICMP 默认拒绝。
3. **内置凭证替换**：按绑定把环境变量里的占位符替换为真实凭证；机器 CA 带 **critical NameConstraints**，把可签发范围限定在绑定 host；拦截器只对绑定 host 终止 TLS，并对响应做 raw/JSON/percent/Base64 scrub。

对 Aegress 最有参考价值的是：**凭证绑定 CA 的 NameConstraints 约束与信任 bundle 组装**、**占位符位置与 HTTP 形态的严格拒绝规则**、**响应 scrub 的编码覆盖面与协议限制**、**SNI 校验与地址重解析/解绑后仍拦截的 fail-closed 细节**，以及外部 decider 协议中“首包有界采样 + 失败即拒绝”的思路。smolvm 的身份是宿主侧一次启动的机器 ID，不提供逐请求 workload identity，其内置凭证替换也不支持 WebSocket/CONNECT 与 Pod 网络。

## 1. 定位与总体架构

```mermaid
flowchart LR
  subgraph Guest["microVM guest"]
    APP["应用进程"] -->|"出站 TCP"| VN["virtio-net 网关（宿主侧）"]
    ENV["环境变量占位符<br/>SMOL_PLACEHOLDER_<TAG>_<32hex>"] --> APP
    CA["/run/smol/credentials/ca.pem（仅公钥）<br/>+ /run/smolvm/ca-bundle.pem"] --> APP
  end
  VN -->|"SMOLMEG2：token + machine_id + parent_id + 目的 + 首包 ≤8 KiB"| DEC["loopback decider（宿主）<br/>返回 0 allow / 1 deny / 2 redirect"]
  DEC -->|"redirect：同一连接变字节流"| UP["上游"]
  VN -->|"静态 allow 规则直拨（不问 decider）"| UP
  EXT["--egress-interceptor 127.0.0.1:43123<br/>SMOLICPT v1 + SMOLVM_INTERCEPTOR_TOKEN"] -.->|"重定向所有已准入出站 TCP"| UP
  CRED["smolvm-credentials 拦截器<br/>仅 443 · guest 侧 HTTP/1.1 · 仅绑定 host 终止 TLS<br/>header / form body 替换 + 响应 scrub"] --> UP
```

| crate | 职责 | 关键路径 |
| --- | --- | --- |
| `smolvm-credentials` | 凭证绑定策略、机器 CA、拦截器、响应 scrub、信任根、地址解析与旁路处理 | `src/{policy,ca,intercept,scrub,roots,resolver,beside,lib}.rs` |
| `smolvm-network` | virtio-net 网关、flow 收集与 decider/拦截器对接 | `crates/smolvm-network/src/` |
| `smolvm-protocol` | `SMOLMEG2` / `SMOLICPT`、`egressRules`、SNI、凭证与 host 模式类型 | `src/{mediated_egress,intercept,egress_rule,sni,credentials,host_pattern}.rs` |
| `smolvm-agent` | guest 内组装 CA bundle 与信任环境变量 | `crates/smolvm-agent/` |

## 2. 绕过防治与信任边界

### 2.1 Mediated egress 的强制条件

- 每个 guest TCP 流由宿主 virtio-net 网关决定；**token 与机器 ID 永不进入 guest**。
- **依赖 virtio-net**：与 TSI、named networking、pod networking、内置凭证替换互斥；Windows、pool worker、embedded SDK fork 尚无 mediated binding 路径（pool 创建与 embedded fork 在快照前拒绝 mediated 源）。
- decider 必须绑定宿主机 loopback；token 必须随机且保密。
- 首包采集最多 100 ms（完整 TLS record 以带 SNI、完整 HTTP 头或首段）；broker 连接或决策失败一律 **deny**。
- 由 decider 决策的流限制 30 分钟空闲、24 小时总寿命；**静态 allow 规则直拨、不询问 decider，也不受此上限约束**。
- 恢复（resume）新启动 VMM 会生成新的 `mediationMachineId`；暂停后的恢复必须重新提供 binding（缺失/无效 400）；portable checkpoint 保留规则与 mediator 要求，但不携带 token。

### 2.2 外部 host interceptor（`SMOLICPT`）

- 通过 `--egress-interceptor 127.0.0.1:43123` 与 `SMOLVM_INTERCEPTOR_TOKEN` 配置；协议 `SMOLICPT` v1：8B magic+version、32B token、family、port、IP；interceptor 返回 1 字节 errno verdict。
- 重定向所有已准入的出站 TCP（含非 HTTPS 与 IPv6），先经 egress allowlist；DNS 由宿主管理；UDP/ICMP 拒绝。
- **不可用或失败不回退直连**；必须 loopback；token 永不进 guest 或 machine record；与 TSI/named/pod/内置凭证不兼容。

### 2.3 L4 规则与受保护地址底线

- 有序 `egressRules`（`transport`、`cidr`、`ports`、`action: allow | deny | redirect`），first-match；省略的维度匹配任意值；`redirect` 必须显式选择 TCP；非法 CIDR 或端口范围在创建/启动时报错。
- 无规则命中时回落到既有 CIDR 与 DNS hostname 策略：通过的 TCP 流进入 decider；UDP/ICMP 默认拒绝，除非 `--allow-udp` 静态规则放行（**排在所有 deny 之后**）。
- 受保护地址底线优先于规则；loopback 例外仍需显式 allow；`--block-private` 保持私网关闭，只有 `--allow-private` 重新打开。
- DNS 查询仍经宿主 resolver 与 hostname 过滤器；支持 `--enforce-sni`。
- 资源上限：每机 256 个等待决策的连接、TCP relay 65536、UDP 4096 等。

**对 Aegress 的启示**：smolvm 的“失败即 deny + 不回退直连 + 受保护地址底线优先于一切规则 + loopback 需显式 allow”与 Aegress fail-closed 契约（设计 05 §3）一致，可直接用于原始 TCP 规则与目标绑定校验（设计 02 §3.8/§3.10、Q16）。**静态 allow 直拨且不问 decider** 的例外在 Aegress 中不适用：Aegress 审计要求覆盖经 gateway 的所有 allow 流量，`passthrough` 仍应记录审计事件。`--enforce-sni` 与 SNI 不可读即关闭（见 §3.3）可写入 TLS 解析硬化条款。

## 3. 数据面：Mediated Egress、凭证拦截与响应 Scrub

### 3.1 `SMOLMEG2` decider 协议 v2

- 一个到 loopback listener 的 TCP 连接代表一个 guest TCP 流；所有整数使用网络字节序。
- 宿主写入：`SMOLMEG2`（8B）、32B token、16B machine ID、16B parent ID（根为全零）、1B IP family（4/6）、2B 目的端口、4 或 16B 目的 IP、2B 首包长度、首包字节。
- decider 校验 token 后返回 1 字节：`0` allow direct、`1` deny、`2` redirect。redirect 时同一 TCP 连接变为数据流，**首包不重放**。
- 首包采集：最多 100 ms；采集完整 TLS record（ClientHello 跨段仍带 SNI）、完整 HTTP 请求头，或其他协议的首段；上限 8 KiB；server-speaks-first 协议最多扣留 100 ms。
- 审计文件 8 MiB 轮转，通过有界 events API（`GET /api/v1/machines/worker/mediation-events`）读取；`mediationMachineId` 在 start 响应与运行中 machine info 暴露，供 decider 预先映射流到机器。

### 3.2 内置凭证替换

- **绑定语法**：`NAME=ENV_VAR@HOST[,HOST...][:body][:set-header=HDR]`。
- **allowed_hosts**：小写 DNS 名或 `*.` 仅子域（**不匹配 apex**）；禁止 IP、scheme、port、公共后缀；必须落在 machine 的 `allow_hosts` 内。
- **占位符**：guest 环境变量得到 `SMOL_PLACEHOLDER_<TAG>_<32hex>`。
- **机器 CA 与 NameConstraints**：machine CA 带 **critical NameConstraints**（permitted subtrees = allowed_hosts）；只把公钥证书 `/run/smol/credentials/ca.pem` 挂进 guest；guest agent 组装 `/run/smolvm/ca-bundle.pem`（镜像根 + 机器 CA + extra CA）并设置 9 个信任环境变量；`--extra-ca-roots` 同时用于互信与 interceptor，且不进入 checkpoint。
- **拦截范围**：仅在 443 终止 TLS；仅 guest 侧 HTTP/1.1（上游可为 h2）；只对绑定 host 终止 TLS。
- **替换位置**：header 替换，或显式 `:body` 的 `application/x-www-form-urlencoded` 整字段替换；`set_header` 模式直接覆写整头。
- **拒绝规则（403/405/415）**：占位符出现在 path、query 或路由帧头 → 403；多个占位符、未知占位符 → 403；错误 host 或 method → 405；非 form body → 415。没有占位符时原样转发（`set_header` 除外）。
- **非绑定 host**：字节透传（真实证书）；连向凭证 host 地址的其他连接，仅当服务器对连接给出的名字提供有效证书时才透传，否则关闭；无法读取 SNI（畸形或 record header > 16 KiB）直接关闭；HelloRetryRequest 重新校验。
- **凭证 host 地址重解析**：每分钟 watchlist 重解析。
- **解绑与更新**：移除的 binding 直到 stop 仍继续拦截并 scrub 旧值；运行中更新 binding 有 2 秒 splice drain，失败返回 409（新 binding 已保存、下次启动生效）。
- **不支持项**：凭证 host 不支持 WebSocket / CONNECT；Kubernetes pod 网络无替换（告警，占位符原样发出；新增 binding 返回 422）。
- **凭证值生命周期**：值不写入 machine record 或 checkpoint；file 源每请求读取，环境变量在 start/resume 读取；API/embedded 提供的值只来自供值方。

### 3.3 响应 Scrub 与协议限制

- **覆盖编码**：raw、JSON、percent、Base64。
- **协议限制**：强制无 Range、无压缩、无 UTF-16；gzip/deflate 会先解码，其他压缩算法返回 502。
- **体积上限**：凭证值 ≤ 8 KiB；请求体缓冲上限 8 MiB。

**对 Aegress 的启示**：smolvm 的凭证拦截规则给出了最严格的“占位符只能出现在哪里”的引用实现：Aegress placeholder 模式应只允许 header 或显式声明的 body 字段，拒绝 path/query/routing-frame 中的占位符并分别返回 403/405/415，写入设计 01 §2.5 与设计 02 §3.5 测试向量。机器 CA 的 critical NameConstraints 为“即使客户端信任了机器 CA，也无法被用于其他域”的强约束，Aegress 可评估在每 workload CA 或每凭证绑定 CA 上施加 permitted subtrees（Phase 1.5/2）；CA bundle 组装与 9 个信任环境变量列表可并入 init helper e2e。响应 scrub 的编码列表（raw/JSON/percent/Base64）与“无法处理即 502”可直接合并进响应脱敏测试集（与 box、OpenSandbox、CubeSandbox 同组）。解绑后仍拦截、2s splice drain、SNI 不可读关闭、HelloRetryRequest 再校验等细节应写入设计 03 §3.3/§11 与设计 05 §3。Kubernetes pod 网络下“占位符原样发出”的告警是 Aegress 的反面教材：Aegress 在拦截/注入不可用时必须 fail-closed，绝不把占位符发往上游。

## 4. 策略模型

| 层面 | 语义 |
| --- | --- |
| L4 规则 | `egressRules` 有序 first-match；`transport`/`cidr`/`ports` 省略即任意；`redirect` 必须显式 TCP；无匹配回落 CIDR 与 DNS hostname 策略 |
| UDP/ICMP | 默认拒绝；`--allow-udp` 静态规则放行且排在所有 deny 之后 |
| 地址底线 | 受保护地址底线优先于所有规则；loopback 需显式 allow；`--block-private` / `--allow-private` |
| DNS | 宿主 resolver + hostname 过滤；`--enforce-sni` |
| 凭证绑定 | `allowed_hosts` 必须落在 machine `allow_hosts` 内；host 仅小写 DNS 或 `*.` 仅子域 |
| 更新 | `egressRules` 与 allow 列表变更对启用了 allow 列表的机器实时生效，否则下次启动生效；运行中 binding 更新有 2s splice drain，失败 409 |
| 策略可执行性 | 无通用表达式/L7 路径/method 策略；凭证绑定的位置规则承担了有限的请求级控制 |

**对 Aegress 的启示**：smolvm 把“凭证可达 host 集合必须 ⊆ 机器允许 host 集合”做成编译期约束，Aegress 设计 01/02 应同样校验 `CredentialSet`/`CredentialRuleSet` 的目标集合与策略 allow 集合的子集关系，避免“网络未放行但凭证绑定存在”的歧义。有序 first-match 可用于原始 TCP 规则的求值说明，但 Aegress 的 L7 仍保持 deny 优先 + default-deny（设计 02 §3.2）。

## 5. 身份与凭证

- **身份**：宿主 mint 的 16B machine ID 与 parent ID（API branch 继承运行中 source 的 binding、获得新身份并以 source 为 parent）；ID 与 token 不进入 guest，用于 decider 把流映射到机器，不是逐请求签名身份。
- **凭证来源**：绑定引用的环境变量或文件；值不落 machine record/checkpoint；运行中更新 binding 失败按 fail-closed 保留旧 binding 到下次启动。
- **占位符与 CA 约束**：guest 只拿到占位符与机器 CA 公钥；NameConstraints 限制机器 CA 只能为绑定 host 签发证书，缩小被滥用面。
- **拦截与替换**：见 §3.2；无 token exchange、OAuth 刷新、`CredentialProvider` 式多来源或发送方约束。

**对 Aegress 的启示**：Aegress 的身份由短时域内 JWT 承担（设计 01 §1），smolvm 的机器 ID 仅适合宿主侧流映射；可吸收的是“身份与密钥材料不进入负载”的隔离姿态——Aegress projected SA token 仅挂载到 sidecar、app 容器不可见（设计 01 §1.3），与 smolvm “token/ID 永不进 guest”同源。占位符与 CA 绑定可作为 Phase 1.5 增强项。

## 6. 审计与可观测

- **Mediated egress 审计**：审计文件 8 MiB 轮转，通过有界 events API 读取；`mediationMachineId` 暴露给 decider 做流映射。
- **绑定与拦截事件**：本次调研的 `credential-substitution.md` 重点描述行为与拒绝语义，未列出独立指标端点；审计/事件以 `crates/smolvm-credentials/src/intercept.rs` 与 host 侧日志为准。
- **诊断边界**：token 不出现在 guest、machine record 或 checkpoint。

**对 Aegress 的启示**：审计文件轮转 + 有界 API 读取可作为设计 03 §10.2/§10.3 的轻量部署参考；Aegress 侧重点仍是结构化审计事件、指标与 admin 端点。

## 7. 部署、接入与管理面

- **启动**：创建机器时提供 `egressRules`，启动时提供 `egressInterceptor`（`address`、`token`、`mediated`）；CLI 等价命令 `machine start --mediated-egress --egress-interceptor 127.0.0.1:43123`，token 经 `SMOLVM_INTERCEPTOR_TOKEN` 提供。
- **恢复与分支**：pause 后 resume 需重新提供 binding（即使 `serve` 重启）；缺失/无效 binding 在修改已保存执行前返回 400；幂等重试与中断恢复保留原 binding 与身份；新 VMM 的 resume/start 生成新 `mediationMachineId`；API branch 继承运行中 source 的 binding 并以 source 为 parent。
- **Checkpoint**：portable checkpoint 保留规则与 mediator 要求，不携带 listener token，恢复时必须新 binding。
- **平台测试**：Linux KVM 或 Apple Silicon macOS（Hypervisor.framework）；`bash tests/mediated_egress_e2e.sh`。
- **Kubernetes / named networks**：均与 mediated egress / 内置凭证替换不兼容（`docs/named-networks.md`、`docs/kubernetes.md`）。

## 8. 设计取舍与局限

1. **Mediated egress 依赖 virtio-net**：与 TSI、named/pod 网络、内置凭证替换互斥；Windows、pool、embedded SDK fork 尚无 binding 路径。
2. **身份非逐请求**：16B machine/parent ID 是 host-side 流映射身份，没有签名 JWT 或 workload identity。
3. **凭证拦截协议范围窄**：仅 443、仅 guest 侧 HTTP/1.1、仅 header 或 form-urlencoded body 整字段、不支持 WebSocket/CONNECT；非 form body 415。
4. **Pod 网络无凭证替换**：告警后占位符原样发出，新增 binding 422；这是需要调用方避免的危险回退。
5. **响应 scrub 的编码限制**：无 Range/压缩/UTF-16；其他压缩返回 502。
6. **静态 allow 流绕过 decider 且无寿命上限**：审计与流控覆盖不完整。
7. **无 L7 路径/method 策略与通用策略引擎**：凭证绑定之外的请求级控制有限。
8. **外部 interceptor 失败不回退直连**：可用性依赖 interceptor 自身高可用，且必须实现 loopback 协议。

## 9. 对 Aegress 的启示

### 9.1 建议直接吸收进 Aegress 实现 / 校验细则

| # | smolvm 做法 | 证据（smolvm） | Aegress 落点 | 建议 |
| --- | --- | --- | --- | --- |
| 1 | **占位符位置严格限制**：仅 header 或显式 body 字段；path/query/路由帧头、多个或未知占位符 403 | `docs/credential-substitution.md`；`crates/smolvm-credentials/src/policy.rs`、`intercept.rs` | 设计 01 §2.5；设计 02 §3.5 | 写入 placeholder 校验规则与 403/405/415 状态码测试向量 |
| 2 | **错误 host/method 405；非 form body 415** | `credential-substitution.md`；`policy.rs` | 设计 02 §3.4/§3.5；设计 03 §4 | 明确请求级错误码表，便于 `aegressctl` 与审计解释 |
| 3 | **机器 CA 带 critical NameConstraints（permitted subtrees = allowed_hosts）** | `crates/smolvm-credentials/src/ca.rs`；`docs/credential-substitution.md` | 设计 03 §3.3；设计 04 CA/CSR；设计 01 §2.6 | Phase 1.5 评估 per-workload / per-binding CA 的 NameConstraints；v1 记录该约束作为 CA 设计增强项 |
| 4 | **CA bundle 组装与信任环境变量**：镜像根 + 机器 CA + extra CA；公钥证书才进 guest；9 个信任环境变量 | `crates/smolvm-agent/`、`docs/credential-substitution.md` | 设计 03 §7（init helper CA bundle）；设计 05 §7 验证 | 与 box 的 6 个变量列表合并成覆盖主流运行时（Go/Python/Node/JVM/git/AWS CLI）的 bundle 测试 |
| 5 | **响应 scrub 覆盖 raw/JSON/percent/Base64；无法处理的压缩 502** | `crates/smolvm-credentials/src/scrub.rs`；`credential-substitution.md` | 设计 03 §4/§8/§10.2；设计 05 §3 | 与 box/OpenSandbox/CubeSandbox 的脱敏用例合并为统一测试集；未支持编码显式 fail-closed |
| 6 | **SNI 不可读（畸形或 record header >16 KiB）关闭；HelloRetryRequest 再校验** | `credential-substitution.md`；`crates/smolvm-credentials/src/intercept.rs`、`smolvm-protocol/src/sni.rs` | 设计 02 §3.10；设计 03 §3.3 | 纳入 TLS 解析边界测试；无法读取 SNI 的连接拒绝而非透传 |
| 7 | **非绑定 host 字节透传，但连向凭证 host 地址的其他连接必须展示匹配名字的有效证书，否则关闭** | `credential-substitution.md` | 设计 02 §3.10；设计 03 §3.3 | 目标绑定硬化：IP/地址复用场景必须校验证书名字；passthrough 不以“未命中绑定”为由放松 |
| 8 | **凭证 host 地址每分钟重解析 watchlist；解绑后继续拦截并 scrub 旧值；更新 2s splice drain，失败 409** | `crates/smolvm-credentials/src/resolver.rs`、`beside.rs`；`credential-substitution.md` | 设计 03 §11；设计 04 快照；设计 05 §3 | 绑定更新与删除采用 drain 窗口；失败保留旧绑定并拒绝新绑定生效；凭证 host 解析结果按 TTL 更新 |
| 9 | **请求体缓冲上限 8 MiB；凭证值上限 8 KiB** | `credential-substitution.md` | 设计 03 §8 | 补入有界默认值表（与 box 16 MiB、nono 16 MiB 对比后取保守默认） |
| 10 | **资源上限**：每机等待决策连接 256、TCP relay 65536、UDP 4096 | `docs/limitations.md`、`docs/mediated-egress.md`（失败关闭与上限章节） | 设计 03 §8 | 为连接队列/中继/待决表设置硬上限并定义拒绝行为 |
| 11 | **失败即拒绝且不回退直连**；token/ID 不进 guest | `docs/mediated-egress.md` | 设计 05 §3；设计 01 §1.3 | 写入 fail-closed 契约；sidecar token 与 CA 私钥只驻留在受信任组件 |
| 12 | **绝不把占位符发往上游**（对照 smolvm Pod 网络告警中的原样发出） | `credential-substitution.md`、`docs/kubernetes.md` | 设计 01 §2.5；设计 05 §3 | 拦截/注入不可用或配置不支持时 fail-closed；增加“占位符泄漏到上游”的负向测试 |
| 13 | **受保护地址底线优先于所有规则；loopback 需显式 allow** | `docs/mediated-egress.md` | 设计 02 §3.10；设计 05 §3 | 合并到 Aegress 内置硬拒绝与 loopback 例外规则 |

### 9.2 可作为 Phase 1.5/2 候选能力的参考原型

1. **凭证绑定 CA 的 NameConstraints**：按 workload 或绑定下发带 permitted subtrees 的 CA，降低 CA 被滥用后的横向风险；需要评估与 Aegress 控制面中间 CA 体系、轮换和叶缓存的兼容性。
2. **外部 decider / interceptor 模式**：若 Aegress 扩展到非 Kubernetes 或无法注入 sidecar 的虚拟化环境，`SMOLMEG2` / `SMOLICPT` 的“宿主网关 + loopback decider + 1 字节裁决”协议可作为轻量外置决策接口参考；首包采样（≤100 ms、≤8 KiB）与失败即拒绝值得保留。
3. **响应 scrub（显式例外）**：面向凭证敏感且必须读取响应体的路由，可参考 smolvm 的编码覆盖与“无法处理即 502”；需与 LLM/SSE 流式快速透传严格隔离。
4. **地址重解析 watchlist 与解绑 drain**：用于长期运行 gateway 的凭证 host IP 变化与快照更新；与 Aegress `resolveHost` 绑定、TTL 和快照原子切换结合。

### 9.3 需要保持 Aegress 自身设计、不宜照搬的点

- **16B machine ID 身份**：Aegress 使用域内身份 JWT + 本地 JWKS 验签（设计 01 §1）或透明模式下的 Cilium identity / SPIFFE mTLS（调研 02），不依赖宿主侧机器 ID。
- **凭证拦截仅 443 + guest 侧 HTTP/1.1 + 无 WebSocket/CONNECT**：Aegress 需支持 HTTP/2、SSE 流式与 MCP；v1 WebSocket 按 Q13 返回 501，Phase 1.5 再扩展。
- **Pod 网络无替换时占位符原样发出**：Aegress 必须 fail-closed，任何情况下都不让占位符到达上游。
- **静态 allow 流绕过 decider 且无上限**：Aegress 所有经网关的流量都应有审计与有界资源；passthrough 也不例外。
- **仅 host/header/form 的有限请求控制**：Aegress 保持 L7 method/path/MCP 工具级策略与 deny 优先语义（设计 02 §3.2/§3.3/§3.6）。
- **依赖 virtio-net 与 TSI/named/pod 互斥**：Aegress 面向 Kubernetes Pod 网络，不采用该接入模型。
- **无通用策略引擎或扩展脚本**：与 ADR-0002 一致，Aegress 保持强类型原生匹配器。

## 10. 与 Aegress 设计对照

| 维度 | smolvm | Aegress（本方案） |
| --- | --- | --- |
| 形态与范围 | microVM 平台（Linux KVM / Apple Silicon）；宿主网关 + decider + 凭证拦截器 | Kubernetes 原生 Agent 沙箱出口网关；Go 控制面 + 节点 DaemonSet 网关（数据面首选 agentgateway（Rust）、Envoy 对照，调研 02） |
| 流量接入 | virtio-net 网关 → loopback decider（`SMOLMEG2`）；或外部 interceptor（`SMOLICPT`） | Pod init iptables DNAT/REDIRECT 80/443 → 节点 DaemonSet 网关（443 SNI 现签叶证书 + TLS 终止，80 Host；默认无 redirector/PROXY v2，仅强制全量 L7 拦截时加轻量边车；调研 02） |
| 绕过防治 | 必须 virtio-net；静态 allow 直拨；受保护地址底线；`--enforce-sni`；不受支持网络类型拒绝 | Cilium CNP 阻断沙箱除 DNS + 网关端口外的直连出口；Pod init iptables 纳管 80/443（调研 02）；无 SNI/非法 Host 默认拒绝 |
| 身份 | 宿主 mint 的 16B machine/parent ID（不进 guest） | 域内身份 JWT（bound SA token 默认，SPIFFE/OIDC 兼容；设计 01）+ 透明模式评估 Cilium identity / SPIFFE mTLS（调研 02，过渡期 Pod IP→SA 映射） |
| 策略模型 | 有序 L4 `egressRules` first-match + DNS hostname 过滤 + allow_hosts；无通用 L7 策略 | 无序 deny 优先 + default-deny + audit；host/段边界前缀/method/MCP tool；原始 TCP 需 `destCIDRs` |
| TLS 与凭证 | 仅绑定 host 在 443 终止 TLS；机器 CA NameConstraints；guest 侧 HTTP/1.1；header/form 替换；响应 scrub | TLS 预检 `Reject/Inspect/Passthrough`；控制面中间 CA + 有界叶缓存；Provider → Set → RuleSet；overwrite + placeholder |
| 凭证来源 | 环境变量 / 文件绑定；值不落 record/checkpoint | K8s CRD：Static Secret、OAuth2 CC、RFC 8693/7523、SSO refresh、WAG（实验）；PDP/CDP 分离 |
| 发送方约束 | 无 | provider 可选 `senderConstraint: none\|dpop\|mtls`，默认关闭、启用 fail-closed |
| 审计与观测 | 8 MiB 轮转审计文件 + 有界 mediation-events API | 结构化审计事件（stdout/OTLP）+ Prometheus 指标 + 分布指标；Admin `:15090` |
| 失败关闭 | broker/决策失败 deny、不回退直连、SNI 不可读关闭；但 Pod 网络占位符原样发出 | 全链路 fail-closed；不把占位符发往上游；快照过期/缺失均拒绝 |

## 11. 源码与文档索引（pinned commit `80d8b85`）

| 主题 | 路径（smolvm 仓库） |
| --- | --- |
| Mediated egress 文档 | [`docs/mediated-egress.md`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/docs/mediated-egress.md) |
| 凭证替换文档 | [`docs/credential-substitution.md`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/docs/credential-substitution.md) |
| 安全模型 / 限制 | [`docs/security-model.md`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/docs/security-model.md)、[`docs/limitations.md`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/docs/limitations.md) |
| Named networks / Kubernetes | [`docs/named-networks.md`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/docs/named-networks.md)、[`docs/kubernetes.md`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/docs/kubernetes.md) |
| 凭证策略、CA、拦截、scrub | [`crates/smolvm-credentials/src/policy.rs`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-credentials/src/policy.rs)、[`ca.rs`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-credentials/src/ca.rs)、[`intercept.rs`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-credentials/src/intercept.rs)、[`scrub.rs`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-credentials/src/scrub.rs) |
| 信任根、解析、旁路 | [`crates/smolvm-credentials/src/roots.rs`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-credentials/src/roots.rs)、[`resolver.rs`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-credentials/src/resolver.rs)、[`beside.rs`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-credentials/src/beside.rs) |
| 网络网关 | [`crates/smolvm-network/src/`](https://github.com/smol-machines/smolvm/tree/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-network/src) |
| 协议：decider / interceptor / 规则 / SNI | [`crates/smolvm-protocol/src/mediated_egress.rs`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-protocol/src/mediated_egress.rs)、[`intercept.rs`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-protocol/src/intercept.rs)、[`egress_rule.rs`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-protocol/src/egress_rule.rs)、[`sni.rs`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-protocol/src/sni.rs)、[`credentials.rs`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-protocol/src/credentials.rs) |
| Guest CA bundle 组装 | [`crates/smolvm-agent/`](https://github.com/smol-machines/smolvm/tree/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/crates/smolvm-agent) |
| E2E 测试脚本 | [`tests/mediated_egress_e2e.sh`](https://github.com/smol-machines/smolvm/blob/80d8b85f733da2db8fa4d7e4155fea7a5b2594b4/tests/mediated_egress_e2e.sh) |

## 12. 参考链接

- 项目主页：https://github.com/smol-machines/smolvm
- Mediated egress：https://github.com/smol-machines/smolvm/blob/main/docs/mediated-egress.md
- 凭证替换：https://github.com/smol-machines/smolvm/blob/main/docs/credential-substitution.md
- 安全模型：https://github.com/smol-machines/smolvm/blob/main/docs/security-model.md
- 限制：https://github.com/smol-machines/smolvm/blob/main/docs/limitations.md
- Kubernetes：https://github.com/smol-machines/smolvm/blob/main/docs/kubernetes.md
