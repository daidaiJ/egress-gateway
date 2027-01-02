# 参考原型：OpenSandbox — 平台内置 egress sidecar、Credential Vault 与 forward 隧道

> 所属专题：[参考原型专题索引](README.md)。调研对象：[opensandbox-group/OpenSandbox](https://github.com/opensandbox-group/OpenSandbox)（Apache-2.0）。快照 commit `a666d8e3e98343657b7bcab82c394296b9560de6`（2027-01-02），调研日期 2027-01-02。
>
> 事实来源：`components/egress/`（Go egress 控制组件 + Python mitmproxy 插件 + nftables）、`oseps/`（0001、0012、0022、0023、0025、0030、0040）、`docs/architecture/network/egress.md` 与 `docs/guides/egress-*.md`、`specs/egress-api.yaml`。文中路径与 OSEP 编号均可在该 commit 核对；设计推论统一标注为「**对 Aegress 的启示**」。

## 0. 结论摘要

OpenSandbox 是完整的 Agent 沙箱平台，其 egress 子系统是平台内置的网络出口控制组件。设计以 **每沙箱 sidecar + nftables 包级拦截 + DNS 代理 + mitmproxy Python 插件 + Credential Vault** 为核心，并提供三种运行模式：`dns`、`dns+nft` 与 `forward`（全部 IPv4 TCP 经 CONNECT 隧道送往中央网关）。

对 Aegress 最有参考价值的是其 **固定优先级的规则求值链**（`reachable.ports.cap → deny.always → allow.always → user networkPolicy → defaultAction`）、**只写 Credential Vault 的绑定与注入细节**（OSEP-0012）、**凭证绑定 TLS**（OSEP-0023）、**Exchange 凭证 resolver SPI**（OSEP-0025）、**vault 快照的加密与 ETag 切换**（OSEP-0040），以及 **forward 模式对中央网关的信任要求**（OSEP-0030）。Fast Sandbox 展示了多沙箱共享 egress 时按源 IP 分 subject 的状态机与隔离约束。

## 1. 定位与总体架构

OpenSandbox 将生命周期编排、数据面执行与出站安全控制分层；egress 位于 `components/egress/`，包含 Go 控制与策略组件、Python mitmproxy 脚本（`mitmscripts/*.py`）和 nftables 规则。

```mermaid
flowchart LR
  subgraph Sandbox["沙箱（Docker 共享 netns / K8s Pod / Fastlet Pod）"]
    APP["应用进程"] --> NFT["nftables 规则<br/>DNS 代理 / 策略端口"]
    APP --> DNS["DNS 代理（pkg/dnsproxy）"]
    NFT --> MITM["mitmproxy + mitmscripts<br/>凭证绑定 TLS 拦截"]
  end
  MITM --> POL["策略求值（pkg/policy）<br/>reachable.ports.cap → deny.always → allow.always → user networkPolicy → defaultAction"]
  MITM --> VAULT["Credential Vault（pkg/credentialvault）<br/>只写绑定 · 占位替换 · Exchange resolver"]
  MITM --> UP["上游 API"]
  VAULT -->|"POST /resolve（ES512 JWT）"| RES["外部凭证 resolver"]
  FWD["forward 模式：CONNECT + Proxy-Authorization +<br/>OpenSandbox-Sandbox-Id/Namespace/Tenant-Name"] --> GW["中央网关（如 agentgateway tunnel 模式）"]
```

| 模块 | 路径 | 职责 |
| --- | --- | --- |
| 策略 | `components/egress/pkg/policy/` | 规则求值、域名索引/集合、IP 求值、host selector、always 规则、原子存储与覆盖率 |
| DNS 代理 | `components/egress/pkg/dnsproxy/` | DNS 过滤与决策日志、豁免、隔离（quarantine） |
| 防火墙 | `components/egress/pkg/firewall/` | nftables 规则生成与下发 |
| 凭证保险库 | `components/egress/pkg/credentialvault/` | 绑定、策略快照、解析回调、resolver 客户端与签名、seal、持久化 |
| MITM | `components/egress/pkg/mitm/` + `mitmscripts/` | mitmproxy 配置与 Python 插件（TLS 决策、凭证绑定、subject 准入、快照、静态透传、上游代理） |
| Sidecar / Fast Sandbox / Forward | `components/egress/internal/{sidecar,fastsandbox,forward,shared,scan}/` | 单沙箱 sidecar、Fast Sandbox 共享 egress、forward 隧道与扫描隔离 |

## 2. 绕过防治与信任边界

- **接入隔离**：Docker 模式下 sidecar 与沙箱共享 netns；Kubernetes 模式下 sidecar 独占 `NET_ADMIN` 能力，用 nftables 在包级实施出口约束。
- **DNS 层**：被拒绝的域名由 DNS 代理返回 **NXDOMAIN**；阻断 DoT/DoH 以关闭加密 DNS 旁路；可选 `dropEstablished` 在策略变更后切断已建立的连接（`internal/sidecar/policy_server_drop_established_test.go`）。
- **Fast Sandbox 共享 egress**：每个 Fastlet Pod 运行一个共享 egress，按**源 IP** 区分 subject；subject 状态机为 `absent → denying → active`，采用 deny-first，并以 data-plane-ready hook 控制就绪。共享 egress 的 CA 来自固定的集群级版本化 CA seed，启动时校验 `IsCA`/`keyCertSign`/有效期。
- **Forward 模式**：init container 预装 deny fence；拒绝非 DNS 的 UDP、ICMP、IPv6 与 link-local 流量。隧道携带 `Proxy-Authorization` 与 `OpenSandbox-Sandbox-Id`、`OpenSandbox-Namespace`、`OpenSandbox-Tenant-Name`；文档要求中央网关：认证隧道、只信任来自已认证 tunnel 的身份头、按 SNI/Host 授权后拨号、拒绝无 SNI 请求、拒绝私网/link-local、可配置策略 DNS（OSEP-0030）。
- **上游代理链**：启用链式上游代理时，先执行本地策略与 vault，本地通过后再 CONNECT；代理端点被视为基础设施，**不进入沙箱 allow set**（mitm 仅对指定 UID 放行，代理 IP 在 drop set 中）；无法链式的流量 fail-closed。
- **CA 故障隔离**：常规模式下 CA sidecar 在启动时生成 CA 并将公钥导出到系统、OpenSSL、NSS、JVM 信任库；CA 异常时只锁住 MITM addon 并通过 `/healthz` 返回 503。
- **显式不兼容项**：gVisor、透明 mesh sidecar、`poolRef` 等场景不受支持（见 egress 文档与 OSEP 约束）。

**对 Aegress 的启示**：Aegress 的“Cilium CNP + Pod init iptables 纳管 80/443 + 节点网关”与 OpenSandbox 的“nftables + DNS 代理”是同一防线思路的两种形态。可直接吸收的是：DNS 拒绝使用 NXDOMAIN 并显式阻断 DoT/DoH；策略切换时提供可选的已建连接切断；CA 异常只影响 MITM 能力并暴露健康状态；forward 模式明确列出中央网关必须验证的信任条件。对应设计 05 §3/§5 与设计 04 的 CNP 模板。

## 3. 数据面：三种 egress 模式与凭证绑定 TLS

### 3.1 运行模式

| 模式 | 拦截层 | 关键行为 |
| --- | --- | --- |
| `dns` | DNS 代理 | 仅按域名策略过滤解析结果，拒绝返回 NXDOMAIN，阻断 DoT/DoH |
| `dns+nft` | DNS + nftables | 在域名过滤之外叠加包级 nftables 规则与可选 `dropEstablished`，覆盖直连 IP 等旁路 |
| `forward` | CONNECT 隧道 | 全部 IPv4 TCP 经 CONNECT 发往中央网关（文档示例为 agentgateway tunnel 模式），携带 `Proxy-Authorization` 与沙箱标识头；init container 预装 deny fence，拒绝非 DNS UDP/ICMP/IPv6/link-local |

### 3.2 凭证绑定 TLS（OSEP-0023）

- **选择性解密**：只有 SNI 命中活动凭证绑定的 TLS 连接才在 MITM 中解密；其余连接不做 L7 处理。
- **连接预算**：每沙箱 32 个、每进程 32768 个 TLS 连接预算。
- **协议限制**：Fast Sandbox 共享 egress 仅支持 HTTP/1.1。
- **主机忽略列表**：拒绝正则形式的 `ignore_hosts`，避免绕过绑定匹配。
- **CA 信任分发**：常规模式启动生成并导出到系统/OpenSSL/NSS/JVM；Fast Sandbox 使用固定集群级版本化 CA seed（校验 `IsCA`、`keyCertSign`、有效期），CA 异常仅锁 MITM addon 并令 `/healthz` 503。

### 3.3 mitmproxy 插件边界

`components/egress/mitmscripts/` 把关键决策拆为独立 Python 模块：`tls_decision.py`（是否解密）、`credential_bound.py` / `credential_bound_h2.py`（凭证绑定注入）、`decision_snapshot.py`、`subject_admission.py` / `subject_runtime.py`（Fast Sandbox subject）、`static_passthrough.py`、`upstream_proxy.py`、`host_selectors.py` 等。Go 侧负责策略编译、快照、连接生命周期与 vault，Python 侧只执行每请求的拦截与注入逻辑。

**对 Aegress 的启示**：Aegress 拒绝 WASM/脚本插件（ADR-0002、设计 03 §9；数据面底座评估 agentgateway（Rust）首选、Envoy 对照，调研 02），OpenSandbox 的 Python mitmproxy 插件属于不宜照搬的实现路径；但其“按 SNI 命中绑定才解密”的判定与连接预算、CA 故障只锁 MITM 的降级语义可直接吸收到设计 03 §3.3 与设计 05 §3。

## 4. 策略模型

策略求值采用**固定优先级链**，与规则声明顺序无关：

```text
reachable.ports.cap
  → deny.always
  → allow.always
  → user networkPolicy
  → defaultAction
```

- **端口可达上限**：`reachable.ports.cap` 位于链首，先于所有允许/拒绝规则收窄可达端口。
- **always 规则**：`deny.always` 优先于 `allow.always`，两者都先于用户策略求值。
- **用户策略**：`user networkPolicy` 是每沙箱下发的策略主体，未命中任何规则时落入 `defaultAction`。
- **默认动作**：`defaultAction` 可配置；Fast Sandbox 采用 deny-first，subject 处于 `denying` 状态时先拒绝再等待激活。
- **DNS 通配**：`*.` 通配不匹配 apex 域名。
- **实现结构**：`pkg/policy` 拆分为 `always_rules.go`、`domain_index.go`、`domain_set.go`、`evaluate_ip.go`、`hostselector/`、`coverage.go`；策略以原子存储（`atomic_store*.go`）读写，配合 revision 机制下发。

策略与 API 形态见 `specs/egress-api.yaml` 与 `components/egress/docs/policy-traffic-vault-flow.md`。

**对 Aegress 的启示**：`reachable.ports.cap → deny.always → allow.always → user networkPolicy → defaultAction` 是不依赖规则顺序的固定偏序，可读性强且便于覆盖率检查。Aegress 设计 02 §3.2 的 deny-overrides + default-deny 与之同向，可吸收“端口可达上限先于 deny/allow”和“always 规则分层”作为未来扩展端口约束时的优先级基线；`coverage.go` 式的规则覆盖分析可纳入 `aegressctl` 校验。

## 5. 身份与凭证

### 5.1 身份与 subject

- 常规模式下每个沙箱一个 sidecar，策略与凭证按沙箱侧绑定。
- Fast Sandbox 每个 Fastlet Pod 共享一个 egress，按源 IP 分 subject（`absent → denying → active`）；该模型的身份粒度是源 IP。
- Forward 模式下沙箱身份通过隧道头传给中央网关，文档要求网关只信任已认证 tunnel 注入的身份头。

### 5.2 Credential Vault（OSEP-0012）

- **只写**：凭证写入 vault 后不提供读回接口，代理只做绑定与注入。
- **绑定匹配**：按 scheme、host、method、path 匹配；多个 binding 只有在**头部面与替换面互不重叠**时才允许组合。
- **认证类型**：`bearer`、`basic`、`apiKey`、`customHeaders`、`passthrough`、`typeless exchange`。
- **占位替换**：支持 path、query、header、body 四个位置；出现路径穿越或歧义时 fail-closed（403 或断流）。
- **响应脱敏**：对响应头做凭证脱敏。
- **存储与快照**：vault 驻留 egress 内存，可选受栅栏保护的文件；使用不可变快照 + ETag `_active` 切换（304/200/404/失败均 fail-closed，失败不切新快照），旧快照保留 30s drain。
- **静态加密（OSEP-0040）**：AES-256-GCM，AAD 区分 local、checkpoint、template 三种用途。

### 5.3 Exchange 凭证（OSEP-0025）

- 代理通过 resolver 的 `POST /resolve` 换取凭证；调用方使用 **ES512 JWT**（P-521 曲线，`0400` 密钥格式）。
- 默认超时 2s、并发上限 32。
- 换取失败时 fail-closed（返回 407 或断流）。
- 交换得到的凭证值**不回写**到 vault 或客户端。

### 5.4 凭证相关组件

`pkg/credentialvault/` 包含 `vault.go`、`policy_snapshot.go`、`resolve_handler.go`、`resolve_admission.go`、`resolver_client.go`、`resolver_signer.go`、`resolver_credential_manager.go`、`seal.go`、`source_exchange.go`、`source_inline.go`、`vaultfile.go` 等，分别覆盖快照、解析回调准入与签名、密钥封装、交换/内联来源与持久化。

**对 Aegress 的启示**：Credential Vault 的“只写 + 精确绑定 + 多绑定面不重叠才组合”与 Aegress 的 `CredentialSet` / 注入面约束高度一致，可补入设计 01 §2.5/§2.6 的校验规则；路径穿越/歧义 fail-closed 对应设计 02 §3.5；ETag `_active` + 不可变快照 + 30s drain 可与 Aegress 的块级快照原子切换（设计 03 §11）互为参照；Exchange resolver 是 Aegress 后续“外部凭证提供器”的原型（见 §9.2）。AES-256-GCM + AAD 用途分离适合离线/快照加密场景。

## 6. 审计与可观测

- **OTLP 指标**：导出 OTLP 指标且**有界基数**，不把域名或 IP 作为指标标签。
- **内核丢包**：通过 NFLOG 采样观测被内核丢弃的包（`docs/guides/egress-drop-telemetry.md`）。
- **决策日志**：DNS 代理与策略求值包含决策日志与测试（`pkg/dnsproxy/decision_log_test.go` 等）。
- **扫描隔离**：`internal/scan` 提供扫描隔离能力配合平台安全流程。
- 本次调研快照中未见面向人工审批或按身份限流的独立子系统；egress 观测以 OTLP 指标、NFLOG 与决策日志为主。

**对 Aegress 的启示**：设计 03 §10.1 的指标同样承诺低基数；可额外吸收“内核丢包 NFLOG 采样”作为 Cilium/iptables 兜底层异常的诊断信号，并把“禁止在指标标签中放域名/IP”写成校验项。

## 7. 部署、接入与管理面

- **Docker / Kubernetes**：sidecar 随沙箱启动；Docker 共享 netns，K8s 独占 `NET_ADMIN`；CA 公钥导出到系统/OpenSSL/NSS/JVM 信任库。
- **Fast Sandbox**：每 Fastlet Pod 一个共享 egress，按源 IP 分 subject，使用集群级固定版本 CA seed，仅 HTTP/1.1，subject 就绪由 data-plane-ready hook 协调。
- **Forward 模式**：init container 安装 deny fence，全部 IPv4 TCP 以 CONNECT 发往中央网关（agentgateway tunnel 模式），网关需按 OSEP-0030 实现认证、身份头信任、SNI/Host 授权拨号与私网拒绝。
- **上游代理**：支持链接企业上游代理；代理端点作为基础设施处理。
- **多沙箱控制面**：OSEP-0022 定义多沙箱 egress 控制面；策略与凭证通过 revision 与快照下发。

## 8. 设计取舍与局限

1. **数据面依赖 Python mitmproxy**：每请求的 TLS 决策与替换逻辑分布在 Python 插件中，带来额外运行时与依赖；Go 组件与 Python 组件之间通过快照和进程边界协作。
2. **Fast Sandbox 身份粒度是源 IP**：共享 egress 按源 IP 划分 subject，适合 Fastlet Pod 内聚模型；不同于逐 Pod workload identity。
3. **Fast Sandbox 仅 HTTP/1.1**，CA 使用固定集群级版本化 seed；CA 异常时 MITM addon 整体锁定。
4. **`*.` 通配不匹配 apex**，规则语义依赖固定优先级链，用户策略无法调整 `always` 规则的相对位置。
5. **Exchange 凭证依赖外部 resolver**：resolver 不可用或超时按 fail-closed 处理，换取结果不回写；异步刷新、SSO 轮换等能力不在 OSEP-0025 描述范围。
6. **集成耦合于 OpenSandbox 平台**：sidecar 注入、Fast Sandbox subject、forward 隧道头均与平台 API / 运行时约定绑定。
7. **不兼容项明确**：gVisor、透明 mesh sidecar、`poolRef` 等场景不受支持。
8. **人工审批与按身份限流**：本次调研的源码与文档中未见对应设计。

## 9. 对 Aegress 的启示

### 9.1 建议直接吸收进 Aegress 实现 / 校验细则

| # | OpenSandbox 做法 | 证据（OpenSandbox） | Aegress 落点 | 建议 |
| --- | --- | --- | --- | --- |
| 1 | **固定优先级链**：`reachable.ports.cap → deny.always → allow.always → user networkPolicy → defaultAction` | `pkg/policy`；`docs/architecture/network/egress.md` | 设计 02 §3.2、`pkg/policy` 实现 | 若引入端口可达上限与 always 规则，采用不依赖规则顺序的固定偏序；在 `aegressctl validate` 增加规则覆盖分析（参考 `coverage.go`） |
| 2 | **DNS 拒绝返回 NXDOMAIN 并阻断 DoT/DoH** | `pkg/dnsproxy/proxy.go`；`github workflow egress-test.yml` | 设计 02 §3.10；设计 05 §3/§5 | 写清明文：DNS 拒绝语义为 NXDOMAIN，DoT/DoH 必须阻断，避免加密 DNS 绕过 |
| 3 | **策略变更切断已建连接（可选 `dropEstablished`）** | `internal/sidecar/policy_server_drop_established_test.go` | 设计 03 §11、设计 02 §3.1 | 为策略收紧提供“仅影响后续新连接”与“切断已建连接”两种模式，默认与 Aegress 语义对齐 |
| 4 | **Credential Vault 只写 + 多绑定面不重叠才组合** | OSEP-0012；`pkg/credentialvault/vault.go` | 设计 01 §2.5/§2.6；设计 02 §4 | 在校验阶段拒绝多个绑定在同一 header/替换面重叠的组合；凭证写接口不提供读回 |
| 5 | **占位替换的路径穿越/歧义 fail-closed** | OSEP-0012；`pkg/credentialvault/` | 设计 02 §3.5；设计 05 §3 | 将路径穿越与歧义（与 nono `ambiguous_path`、box 多解路径同构）统一纳入 403/断流规则并补测试向量 |
| 6 | **响应头凭证脱敏** | OSEP-0012 | 设计 03 §10.2；设计 05 §3 | 响应头/体中的凭证值按绑定形态脱敏；与 box/smolvm 的响应 scrub 合并成统一测试集 |
| 7 | **不可变快照 + ETag `_active` + 30s drain** | `pkg/credentialvault/policy_snapshot.go`、`decision_snapshot.go` | 设计 03 §11；设计 04 §11 | 快照切换保持旧版本 30s drain 以覆盖在途请求；失败时保持旧快照并显式告警 |
| 8 | **Exchange resolver + ES512 JWT + 有界超时/并发 + 不回写** | OSEP-0025；`pkg/credentialvault/resolver_*.go` | 设计 01 §2.2/§2.3 | 作为 Aegress 未来“外部凭证提供器”接口参考：调用方 JWT 认证、默认 2s/32 并发、失败 fail-closed、交换值不回写 |
| 9 | **快照静态加密 AAD 用途分离** | OSEP-0040；`pkg/credentialvault/seal.go` | 设计 04（控制面快照存储）；设计 05 §3 | 若持久化凭证快照或 checkpoint，使用 AEAD 并按 local/checkpoint/template 分离 AAD |
| 10 | **凭证绑定 TLS 的连接预算与 CA 故障隔离** | OSEP-0023；`components/egress/docs/mitmproxy-transparent.md` | 设计 03 §3.3；设计 04 CA/CSR；设计 05 §3 | 为每沙箱/每 gateway 设置 TLS 握手与并发上限；CA 异常只关闭 MITM 能力并暴露健康状态 |
| 11 | **Forward 模式的网关信任要求** | OSEP-0030；`docs/guides/egress-forward-mode.md` | 设计 04（显式代理/隧道入口预留）；设计 05 §3 | 若未来支持显式代理/隧道接入，明确：只信任已认证 tunnel 的身份头、按 SNI/Host 授权拨号、拒绝无 SNI、拒绝私网/link-local |
| 12 | **上游代理端点视为基础设施** | `docs/guides/egress-upstream-proxy.md`；`internal/sidecar/nft.go` | 设计 02 §3.10；设计 03 §5 | 链式上游代理地址不进入沙箱 allow set；mitm 仅对指定 UID 接受连接；不可链式流量 fail-closed |
| 13 | **OTLP 有界基数 + NFLOG 丢包采样** | `components/egress/docs/opentelemetry.md`；`docs/guides/egress-drop-telemetry.md` | 设计 03 §10.1 | 指标标签不含域名/IP；把 NFLOG 采样作为内核层丢包诊断的参考 |

### 9.2 可作为 Phase 1.5/2 候选能力的参考原型

1. **外部 Exchange 凭证提供器（OSEP-0025）**：Aegress 的 CDP 可在 `CredentialProvider` 中增加“外部 resolver”类型，借鉴 ES512 JWT 调用方认证、2s 超时、32 并发、失败 fail-closed、交换值不回写；需补齐 Aegress 已有的 per-identity 缓存与单写者刷新边界。
2. **Forward / 隧道模式**：面向无法注入 sidecar 或需要统一出口 IP 的环境，可参考 OSEP-0030 的 CONNECT + 身份头 + 网关信任要求；与 Aegress 现有 `nodeIP:15080` / `service:15080` 直连模型互补。
3. **凭证绑定 TLS 选择性与连接预算**：若未来需要降低缺少凭证绑定的目的地的解密成本，可参考按 SNI 命中活动绑定才解密的判定；Aegress v1 的 TLS 预检仍以策略 `Reject/Inspect/Passthrough` 为准（设计 02 §3.7）。
4. **加密凭证快照（OSEP-0040）**：用于离线策略包、checkpoint 或控制面持久化，采用 AES-256-GCM + 用途分离 AAD。

### 9.3 需要保持 Aegress 自身设计、不宜照搬的点

- **Python mitmproxy 插件数据面**：Aegress 不使用 Python、Lua、JS 或 WASM 扩展（ADR-0002、设计 03 §9；数据面底座评估 agentgateway（Rust）/ Envoy，调研 02）。
- **Fast Sandbox 的源 IP subject 与固定集群级 CA seed**：Aegress 以域内身份 JWT（设计 01 §1）及透明模式下的 Cilium identity / SPIFFE mTLS（调研 02）作为策略主体；CA 由控制面统一签发与轮换（设计 04）。
- **平台耦合的 sidecar / API 约定**：Aegress 保持 runtime 无关的 Kubernetes CRD + 准入注入路径。
- **凭证能力范围**：OpenSandbox 以静态绑定 + 外部 resolver 为主；Aegress 的 RFC 8693 / RFC 7523 / OAuth2 CC / SSO refresh 单写者轮换 / 可选 DPoP、mTLS 发送方约束继续作为核心差异化（设计 01 §2）。
- **规则通配**：OpenSandbox `*.` 不匹配 apex，与 Aegress 单标签通配语义一致；保持 Aegress 不使用多层通配与正则。

## 10. 与 Aegress 设计对照

| 维度 | OpenSandbox | Aegress（本方案） |
| --- | --- | --- |
| 形态与范围 | 沙箱平台内置 egress 组件（sidecar / Fast Sandbox / forward） | Kubernetes 原生 Agent 沙箱出口网关；Go 控制面 + 节点 DaemonSet 网关（数据面首选 agentgateway（Rust）、Envoy 对照，调研 02） |
| 流量接入 | sidecar + nftables + DNS 代理 + mitmproxy；forward 模式 CONNECT 隧道 | Pod init iptables DNAT/REDIRECT 80/443 → 节点 DaemonSet 网关（443 SNI 现签叶证书 + TLS 终止，80 Host；默认无 redirector/PROXY v2，仅强制全量 L7 拦截时加轻量边车；调研 02） |
| 绕过防治 | nftables、NXDOMAIN、阻断 DoT/DoH、可选 `dropEstablished`、forward deny fence | Cilium CNP 阻断沙箱除 DNS + 网关端口外的直连出口；Pod init iptables 纳管 80/443（调研 02） |
| 身份 | 沙箱 / Fast Sandbox 源 IP subject / forward 模式已认证 tunnel 身份头 | 域内身份 JWT（bound SA token 默认，SPIFFE/OIDC 兼容；设计 01）+ 透明模式评估 Cilium identity / SPIFFE mTLS（调研 02，过渡期 Pod IP→SA 映射） |
| 策略模型 | 固定优先级链 `reachable.ports.cap → deny.always → allow.always → user networkPolicy → defaultAction`；`*.` 不含 apex | 无序规则 deny 优先、default-deny、audit；host 精确/单标签通配、段边界路径前缀、method、MCP tool |
| TLS | 凭证绑定 SNI 才解密；连接预算 32/32768；Fast Sandbox 仅 HTTP/1.1；CA 故障锁 MITM | TLS 预检 `Reject/Inspect/Passthrough`；控制面中间 CA + 有界叶缓存；passthrough 目标绑定 |
| 凭证 | Credential Vault（只写） + 占位替换 + Exchange resolver（ES512） | Provider → Set → RuleSet 三层；Static Secret、OAuth2 CC、RFC 8693/7523、SSO refresh、WAG（实验）；PDP/CDP 分离 |
| 注入与脱敏 | path/query/header/body 占位替换；响应头脱敏；多绑定面不重叠才组合 | overwrite 默认 + placeholder 可选；精确 host/前缀/method 绑定；`requireCredentials`；响应脱敏与审计 |
| 发送方约束 | 本次调研范围未见对应设计 | provider 可选 `senderConstraint: none\|dpop\|mtls`，默认关闭、启用 fail-closed |
| 审批与限流 | 本次调研范围未见对应设计 | v1 不设人工审批；可参考 nono/agent-vault 作为后续候选 |
| 审计与指标 | OTLP 指标（有界基数、不含域名/IP）、NFLOG 采样、决策日志 | 结构化审计事件 + Prometheus 指标 + 分布指标；上游 URL 脱敏 |
| 长期运行 | 组件化 egress；Python 插件与 Go 组件协作；快照 ETag 切换 | 7×24 驻留节点网关；无 WASM/CEL/脚本；有界缓存/池/快照原子切换 |

## 11. 源码与文档索引（pinned commit `a666d8e`）

| 主题 | 路径（OpenSandbox 仓库） |
| --- | --- |
| Egress 架构文档 | [`docs/architecture/network/egress.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/docs/architecture/network/egress.md) |
| 策略 / 流量 / Vault 流程 | [`components/egress/docs/policy-traffic-vault-flow.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/components/egress/docs/policy-traffic-vault-flow.md) |
| Fast Sandbox 共享 egress | [`components/egress/docs/fast-sandbox-docs.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/components/egress/docs/fast-sandbox-docs.md) |
| MITM 透明代理 | [`components/egress/docs/mitmproxy-transparent.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/components/egress/docs/mitmproxy-transparent.md) |
| OTLP / 丢包遥测 | [`components/egress/docs/opentelemetry.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/components/egress/docs/opentelemetry.md)、[`docs/guides/egress-drop-telemetry.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/docs/guides/egress-drop-telemetry.md) |
| Forward 模式 / 上游代理 | [`docs/guides/egress-forward-mode.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/docs/guides/egress-forward-mode.md)、[`docs/guides/egress-upstream-proxy.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/docs/guides/egress-upstream-proxy.md) |
| OSEP：FQDN 出口控制 | [`oseps/0001-fqdn-based-egress-control.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/oseps/0001-fqdn-based-egress-control.md) |
| OSEP：Credential Vault | [`oseps/0012-credential-vault.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/oseps/0012-credential-vault.md) |
| OSEP：多沙箱 egress 控制面 | [`oseps/0022-multi-sandbox-egress-control-plane.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/oseps/0022-multi-sandbox-egress-control-plane.md) |
| OSEP：凭证绑定 TLS 拦截 | [`oseps/0023-credential-bound-tls-interception.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/oseps/0023-credential-bound-tls-interception.md) |
| OSEP：Vault Provider SPI（Exchange） | [`oseps/0025-credential-vault-provider-spi.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/oseps/0025-credential-vault-provider-spi.md) |
| OSEP：上游代理与 forward 模式 | [`oseps/0030-egress-upstream-proxy-forward-mode.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/oseps/0030-egress-upstream-proxy-forward-mode.md) |
| OSEP：Vault 快照加密 | [`oseps/0040-credential-vault-snapshot-encryption.md`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/oseps/0040-credential-vault-snapshot-encryption.md) |
| 策略求值 | [`components/egress/pkg/policy/`](https://github.com/opensandbox-group/OpenSandbox/tree/a666d8e3e98343657b7bcab82c394296b9560de6/components/egress/pkg/policy)（`always_rules.go`、`domain_index.go`、`domain_set.go`、`evaluate_ip.go`、`coverage.go`、`hostselector/`、`atomic_store.go`） |
| DNS 代理 | [`components/egress/pkg/dnsproxy/`](https://github.com/opensandbox-group/OpenSandbox/tree/a666d8e3e98343657b7bcab82c394296b9560de6/components/egress/pkg/dnsproxy)（`proxy.go`、`exempt.go`、`quarantine` 相关测试） |
| 防火墙 | [`components/egress/pkg/firewall/`](https://github.com/opensandbox-group/OpenSandbox/tree/a666d8e3e98343657b7bcab82c394296b9560de6/components/egress/pkg/firewall) |
| 凭证保险库 | [`components/egress/pkg/credentialvault/`](https://github.com/opensandbox-group/OpenSandbox/tree/a666d8e3e98343657b7bcab82c394296b9560de6/components/egress/pkg/credentialvault)（`vault.go`、`policy_snapshot.go`、`decision_snapshot.go`、`resolve_handler.go`、`resolve_admission.go`、`resolver_client.go`、`resolver_signer.go`、`seal.go`、`vaultfile.go`） |
| Sidecar 与 nftables / 策略服务 | [`components/egress/internal/sidecar/`](https://github.com/opensandbox-group/OpenSandbox/tree/a666d8e3e98343657b7bcab82c394296b9560de6/components/egress/internal/sidecar)（`nft.go`、`mitm.go`、`policy_server.go`、`revision_launch.go`） |
| Fast Sandbox 共享 egress | [`components/egress/internal/fastsandbox/`](https://github.com/opensandbox-group/OpenSandbox/tree/a666d8e3e98343657b7bcab82c394296b9560de6/components/egress/internal/fastsandbox)（`interception.go`、`subject_launch.go`、`subject_queue.go`、`policy_snapshot.go`） |
| Forward 模式 | [`components/egress/internal/forward/`](https://github.com/opensandbox-group/OpenSandbox/tree/a666d8e3e98343657b7bcab82c394296b9560de6/components/egress/internal/forward)（`forward_mode.go`） |
| mitmproxy 配置与插件 | [`components/egress/mitmproxy/config.yaml`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/components/egress/mitmproxy/config.yaml)、[`components/egress/mitmscripts/`](https://github.com/opensandbox-group/OpenSandbox/tree/a666d8e3e98343657b7bcab82c394296b9560de6/components/egress/mitmscripts)（`credential_bound.py`、`tls_decision.py`、`subject_admission.py`、`decision_snapshot.py`、`upstream_proxy.py`） |
| Egress API 规格 | [`specs/egress-api.yaml`](https://github.com/opensandbox-group/OpenSandbox/blob/a666d8e3e98343657b7bcab82c394296b9560de6/specs/egress-api.yaml) |

## 12. 参考链接

- 项目主页：https://github.com/opensandbox-group/OpenSandbox
- Egress 架构：https://github.com/opensandbox-group/OpenSandbox/blob/main/docs/architecture/network/egress.md
- Forward 模式指南：https://github.com/opensandbox-group/OpenSandbox/blob/main/docs/guides/egress-forward-mode.md
- 上游代理指南：https://github.com/opensandbox-group/OpenSandbox/blob/main/docs/guides/egress-upstream-proxy.md
- Credential Vault OSEP：https://github.com/opensandbox-group/OpenSandbox/blob/main/oseps/0012-credential-vault.md
- 凭证绑定 TLS OSEP：https://github.com/opensandbox-group/OpenSandbox/blob/main/oseps/0023-credential-bound-tls-interception.md
- Credential Vault Provider SPI（Exchange）：https://github.com/opensandbox-group/OpenSandbox/blob/main/oseps/0025-credential-vault-provider-spi.md
- 上游代理与 Forward 模式 OSEP：https://github.com/opensandbox-group/OpenSandbox/blob/main/oseps/0030-egress-upstream-proxy-forward-mode.md
- 快照加密 OSEP：https://github.com/opensandbox-group/OpenSandbox/blob/main/oseps/0040-credential-vault-snapshot-encryption.md
