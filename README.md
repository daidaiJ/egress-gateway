# Aegress

**面向 Agent 沙箱与运行时的身份感知 L7 出口网关（Kubernetes 原生，Cilium 协同）。**

> 工作名 **Aegress**（AI / Agent + Egress）。当前仓库处于 **Phase 0：调研与方案设计**，尚未进入编码实现。

Aegress 的场景定位是 **Agent 沙箱与运行时特化**：面向运行不可信代码的沙箱 Pod（代码解释器、工具执行器、浏览器自动化、MCP/LLM Agent 运行时），在出口路径上完成 **身份验签 → L7 黑白名单 → 凭证换取/刷新 → 请求头注入 → 上游转发**。沙箱编排器/运行时（如 OpenKruise Agents Sandbox、kagent Agent Substrate、OpenShell 风格 runtime 或自研 agent runtime）只需给沙箱 Pod 打上 `aegress.io/inject: "true"`，Aegress 即可透明接管其出站 L7 流量。L3/L4 的基础隔离与放行交给 **Cilium CNI**，Aegress 专注 Cilium 难以覆盖的 L7 域名/路径/方法粒度、MCP 工具级策略与凭证经纪（credential brokerage）。

## 场景定位：Agent 沙箱与运行时特化

| 场景特征 | Aegress 的针对性设计 |
| --- | --- |
| 沙箱内运行不可信代码、可能被 prompt injection 操纵 | 沙箱永远拿不到真实凭证；凭证只在 gateway 内存中按策略换取、缓存、注入；PDP/CDP 严格分离 |
| 沙箱 Pod 生命周期短、创建/销毁频繁（高周转） | 准入注入与 init/redirector 启动全链路有界；gateway 本地缓存动态证书与快照；控制面只做一次快照编译与流式推送，无逐 Pod/逐请求控制面调用 |
| 每个沙箱需要独立身份、独立策略与审计 | 以 Kubernetes projected ServiceAccount token（默认，短 TTL、受众绑定、仅挂载到 sidecar）识别沙箱身份；按 namespace + ServiceAccount 选择 `EgressPolicy` |
| 运行时多样、需要零侵入接入 | 不绑定特定 runtime：标准 Pod label/annotation + Pod 模板即可接入；native sidecar（K8s ≥1.29）与 classic sidecar 两种注入模式 |
| 出站目标以 LLM API、MCP Server、包仓库、企业内部 API 为主 | 精确域名 + 子路由前缀 + method 的凭证绑定；MCP/JSON-RPC 工具级黑白名单；**LLM 请求按白名单直接流式快速透传**（不解析、不缓冲、不改写请求/响应体） |
| LLM 与 SSE 流量低开销 | LLM API（如 `/v1/responses`、chat completions、SSE 流）只做头部解析 + 白名单判定 + 可选请求头凭证注入，随后请求/响应体流式透传、逐块 flush；热路径不做 JSON 解析、响应缓存或内容审查 |
| 企业上游要求发送方约束凭证 | 可选 provider 能力：DPoP（RFC 9449）与 mTLS 绑定令牌（RFC 8705），默认关闭，启用后 fail-closed |
| 沙箱可能尝试绕过网关（QUIC、IPv6、直连外网） | init 容器阻断未标记 QUIC/IPv6；Cilium CNP 在 L4 层只放行 DNS + gateway；双重兜底、默认拒绝 |

## 为什么需要它

Agent 负载天然持有可执行任意代码、可被 prompt injection 操纵的能力。把长期 API Key 放进环境变量或 Pod Spec，等于把可复用凭证交给一个不可信的概率系统。现有方案各自覆盖了一部分：

- **OpenShell** 用 kernel sandbox + supervisor + provider profile 管住凭证只去授权 endpoint，并支持 OAuth2 refresh token 轮换；
- **OpenKruise Agents** 用 in-pod L4 proxy + 中央 Envoy egress gateway + SecurityProfile 做 L7 block/tokenTransformation；
- **kagent / Agent Substrate** 用 SPIFFE 身份、默认拒绝和 EgressPolicy 在网关注入 Secret 或 Actor token；
- **agentgateway** 演示了 RFC 8693 / RFC 7523 / OBO / WAG 等 token exchange 与 MCP 工具级授权；
- **Cilium** 提供成熟的 L3/L4/DNS 策略和稳定出口 IP，但 deny 策略不支持 L7 与 FQDN，且不负责凭证换取与注入。

Aegress 的差异点是把这些能力收敛成一个 **Kubernetes 原生、身份驱动、凭证不落负载、控制面 Go + 数据面 Rust、可长期稳定运行** 的 L7 出口网关。

## 目标能力（设计目标）

| 能力 | 说明 |
| --- | --- |
| 透明接入 | Mutating Admission Webhook 根据 `aegress.io/inject: "true"`（label 或 annotation）注入 init container + 原生 sidecar redirector；在 Pod netns 内用 iptables 将目标流量重定向到本地 redirector |
| 两种数据面形态 | **DaemonSet（node-local）** 与 **Deployment + Service（cluster service）** 运行同一 Rust gateway 二进制，由 sidecar 选择 `nodeIP:15080` 或 `service:15080` |
| 域内身份 | 负载只携带短期、受众绑定的身份 JWT（默认 Kubernetes projected ServiceAccount token，兼容 SPIFFE JWT-SVID / 企业 OIDC）；gateway 本地用快照里的 JWKS 验签，不经控制面逐请求鉴权 |
| 凭证经纪 | 用域内身份 **换取** 预先注册或动态申领的凭证：Static Secret、OAuth2 Client Credentials、RFC 8693 Token Exchange、RFC 7523 JWT Bearer、SSO refresh token（单写者轮换）、实验性 WAG |
| 凭证注入 | 在 gateway 内按精确域名 + 子路由前缀 + HTTP method 绑定，注入请求头；凭证只存在于 gateway 内存，负载只能看到占位符或什么都不看到；上游 401 不盲目重放，缺失凭证 fail-closed |
| 可选发送方约束 | 对支持的上游启用 DPoP（RFC 9449）或 mTLS 绑定令牌（RFC 8705）：gateway CDP 持有证明密钥/客户端证书并逐请求生成证明；provider 字段 `senderConstraint: none\|dpop\|mtls`，默认关闭，启用后失败 fail-closed，缓存键纳入约束模式 |
| 控制面分发 | Go 控制面把策略/JWKS/凭证配置/证书按 namespace/provider/JWKS/每 gateway 拆成内容寻址块，经 mTLS gRPC 双向流 watch 做**块级增量推送 + zstd 压缩 + Manifest 提交**：只发 gateway 缺失的脏块，未变化块跨版本/重连/leader 切换复用；ACK/NACK、心跳、`valid_until` 过期 fail-closed；数据面不直接访问 Kubernetes API |
| 可观测与性能剖析 | 分阶段低基数指标 + 稳定命名 trace span + 慢请求日志；Go 控制面预留 `pprof`/`runtime/metrics`，Rust 数据面预留 `pprof-rs` CPU 剖析、`tokio-metrics`、jemalloc 堆剖析与可选 Pyroscope 持续剖析推送；剖析端点默认关闭、仅集群内访问 |
| 凭证复用模型 | `CredentialProvider`（怎么取）→ `CredentialSet`（一组注入绑定）→ `CredentialRuleSet`（可复用的匹配规则集：精确域名/路径前缀/method）→ `EgressPolicy`（L7 ACL 引用规则集） |
| L7 黑白名单 | 设定即白名单：allow 规则授权、deny 规则拦截，**deny 永远优先于 allow**，未匹配默认拒绝；支持 `audit` 影子模式、TLS passthrough、MCP/JSON-RPC 工具级匹配 |
| LLM / SSE 快速透传 | LLM API 作为白名单目标，请求/响应体全程流式转发、不整包缓冲、不做 JSON 解析或内容改写；仅在策略存在 MCP 规则时对小体积 JSON-RPC 请求体做有界读取 |
| TLS 终止 | gateway 持有由 workload 中间 CA 签发的动态叶证书（rustls + rcgen），在 gateway 内终止 TLS 并重新校验上游 TLS；需要 mTLS 穿透的上游走 SNI passthrough |
| 与 Cilium 分工 | Cilium 负责 L3/L4/DNS/元数据阻断/稳定出口 IP；Aegress 负责 L7 与凭证。托管 Pod 的 Cilium 策略只允许 DNS + gateway，从网络层堵死绕过 |
| 长期稳定 | 数据面纯原生 Rust：**不使用 WASM、Lua、JS、CEL 或任何用户可加载代码**；热路径无锁竞争、`ArcSwap` 原子快照、全链路有界缓冲/有界缓存/背压/超时/过载保护 |

## 架构总览

```mermaid
flowchart LR
  subgraph Pod["Agent / Sandbox Pod (managed)"]
    APP["app container<br/>只信任 Workload CA"] -->|TCP 80/443| IPT["iptables REDIRECT<br/>(init container)"]
    IPT --> RED["aegress-redirector<br/>(native sidecar, Rust)"]
    SA["projected SA token<br/>aud=aegress, sidecar-only"] --> RED
  end

  subgraph CP["Control Plane (Go)"]
    WH["Admission Webhook"]
    CTRL["Controllers<br/>CRDs / CA / CSR / Snapshot Compiler"]
    WH --> CTRL
  end

  subgraph DP["Data Plane (Rust)"]
    GW["aegress-gateway<br/>DaemonSet (node) 或 Deployment+Service"]
    PDP["PDP: 身份验签 + L7 策略"]
    CDP["CDP: Token Exchange / Cache / Inject<br/>可选: DPoP · mTLS 发送方约束"]
    GW --> PDP --> CDP
  end

  RED -->|"TLS（服务端认证）: PROXY v2 + TLV 0xE0 身份 JWT"| GW
  CTRL -->|"mTLS gRPC watch：流式推送版本化快照（策略、JWKS、凭证、证书）"| GW
  WH -.->|"mutate Pod"| Pod

  subgraph Cilium["Cilium CNI (L3/L4 guardrail)"]
    CNP["CNP: egress allow only DNS + gateway<br/>deny metadata / bypass; Egress GW for stable IP"]
  end

  GW -->|"HTTPS (re-originated TLS)<br/>+ injected credential header"| UP["External / internal API, MCP server"]
  GW -.->|"token exchange / JWKS federation"| IDP["Enterprise IdP / WIF / WIP"]
```

## 关键架构决策（详见 ADR）

1. **控制面 Go，数据面 Rust**：CRD、Admission Webhook、CA、Kubernetes watch、gRPC 快照分发全部用 Go；TLS MITM、策略匹配、凭证换取/缓存、redirector、init helper 全部用 Rust 编译为原生二进制。控制面以 leader 为单写者编译**内容寻址分块的版本化快照**（`POLICY`/`CREDENTIAL`/`CREDENTIAL_TOKEN`/`IDENTITY_JWKS`/`GATEWAY_TLS`），通过 **mTLS gRPC 双向流 watch** 只推送 gateway 缺失的块 + `SnapshotManifest`（zstd 压缩；数据面回 ACK/NACK/缺块请求、心跳与续租，`valid_until` 过期 fail-closed）；数据面不直接 watch Kubernetes API，重连/leader 切换通过 `known_block_digests` 复用已有块。见 [ADR-0001](docs/adr/0001-go-control-plane-rust-data-plane.md)。
2. **拒绝 in-process WASM / 动态脚本插件**：策略字段是强类型、非图灵完备的声明式匹配器（精确/单标签通配 host、路径前缀、method、MCP 工具名），由 Rust 原生数据结构直接匹配；不引入 WASM 线性内存、插件生命周期与 ABI 兼容性风险。见 [ADR-0002](docs/adr/0002-no-wasm-native-policy-engine.md)。
3. **身份与凭证分离（PDP / CDP）**：PDP 只产出 allow/deny 决策与“需要哪些凭证”的引用，永远不接触凭证值；CDP 只按已批准的引用解析并注入凭证，不做策略判断。两者在代码中是独立 crate，保留拆分为独立进程/服务的边界。凭证经纪采用 CB4A Model A（Proxy Gateway）；发送方约束（DPoP / mTLS 绑定令牌）作为默认关闭的可选 provider 能力，启用后由 CDP 内存持有证明密钥/证书并 fail-closed。见 [ADR-0003](docs/adr/0003-identity-and-credential-brokerage.md)。
4. **Cilium 管 L4，Aegress 管 L7 + 凭证**：不重复实现全局 L4 防火墙；托管 Pod 的 CNP 只允许 DNS + gateway，使 L3/L4 绕过在 CNI 层就失败；不对托管 Pod 叠加 Cilium L7 Envoy 规则。见 [ADR-0004](docs/adr/0004-cilium-l4-aegress-l7.md)。
5. **Deny 优先、默认拒绝**：同一 workload 选中的策略合并后，任何 deny 匹配即拒绝；allow 规则提供白名单；无匹配即拒绝；`audit` 策略只记录不授予访问。见 [ADR-0005](docs/adr/0005-deny-overrides-allow.md)。

## 文档导航

| 文档 | 内容 |
| --- | --- |
| [调研：参考项目与标准](docs/research/01-landscape.md) | OpenShell、OpenKruise Agents、kagent、agentgateway、Envoy AI Gateway、Kuadrant/Istio、Cilium、CB4A/WAG、OAuth/OIDC/SPIFFE 的事实梳理与对比 |
| [调研 02：方案评估与最小原型验证](docs/research/02-prototype-evaluation.md) | 对 `方案.md` 的逐条核对、Go 最小原型 14/14 场景 e2e、Envoy PROXY v2/TLV 边界对比、延迟基线、落地选型与后续路线 |
| [参考原型专题](docs/research/reference/README.md) | 按项目拆分的 7 篇参考原型专题：nono、OpenSandbox、CubeSandbox、Infisical agent-vault、strands-agents/box、smolvm、OpenKruise Agents（2026 proposals）——出口网关能力横向对比、实现的工程细节与对 Aegress 的启示 |
| [设计 00：总览与请求全链路](docs/design/00-overview.md) | 沙箱/运行时定位、组件职责、两种部署模式、一次 HTTPS 请求的完整生命周期、与 Cilium 的边界 |
| [设计 01：身份与凭证经纪](docs/design/01-identity-and-credentials.md) | 域内身份验签、Token Exchange、刷新与缓存、CRD 草案（Provider / Set / RuleSet）、可选发送方约束（DPoP / mTLS 绑定令牌）、交互式 SSO 的边界 |
| [设计 02：L7 策略模型](docs/design/02-policy-model.md) | 黑白名单语义、TLS 拦截判定、凭证规则集精确绑定、MCP 匹配、YAML 示例、与参考项目的取舍 |
| [设计 03：Rust 数据面与稳定性](docs/design/03-data-plane.md) | rustls/hyper/rcgen 数据面结构、LLM/SSE 快速透传、透明拦截、动态证书缓存、长稳设计（有界一切）、拒绝 WASM 的具体理由、可观测性与性能剖析（pprof-rs/jemalloc/tokio-metrics/Pyroscope）、性能与测试策略 |
| [设计 04：Go 控制面与 Cilium 集成](docs/design/04-control-plane-and-cilium.md) | 控制面组件与 leader 单写者、Webhook 注入细节、CA/CSR/轮换、Snapshot 分块与 Manifest proto、gRPC watch 增量推送/压缩/ACK/NACK/续租、Refresh 单写者、控制面 pprof/Pyroscope、Cilium 责任矩阵与 CNP 模板、两种模式注意点 |
| [设计 05：安全、可靠性与路线图](docs/design/05-security-reliability-roadmap.md) | 沙箱威胁模型、fail-closed 语义、可观测性与剖析边界、分阶段路线图、验收标准、待确认问题 |
| [ADR 目录](docs/adr/README.md) | 5 个关键架构决策记录（Go/Rust 分工与 gRPC 快照 watch、无 WASM、凭证经纪与发送方约束、Cilium 分工、deny 优先） |
| [原型：mini-gateway](prototypes/mini-gateway/README.md) | 最小 Go 网关 + redirector 原型，e2e/基准/Envoy 对照脚本 |

## 规划中的仓库结构（实现阶段）

```text
cmd/                         # Go: aegress-controller, aegress-broker (phase 2), aegressctl
api/v1alpha1/                # Go CRD types (EgressPolicy, CredentialProvider/Set/RuleSet, ...)
internal/controller/         # Go controllers, webhook, CA, snapshot compiler
proto/                       # Snapshot / enrollment gRPC schema (Go + Rust codegen)
crates/
  aegress-proxy/             # Rust gateway: listeners, TLS MITM/passthrough, HTTP/2, admin
  aegress-policy/            # Rust PDP: compiled matchers, evaluate (no secret types)
  aegress-credential/        # Rust CDP: providers, token cache, injection
  aegress-redirector/        # Rust in-pod sidecar
  aegress-init/              # Rust init helper: iptables + CA bundle
  aegress-common/            # PROXY v2, snapshot types, telemetry
deploy/helm/aegress/         # Helm chart (controller, gateway DaemonSet/Deployment, Cilium CNPs)
deploy/examples/             # 策略与凭证示例
docs/                        # 调研、设计、ADR
```

## 非目标（v1）

- 不替代 Cilium 做 L3/L4 防火墙、稳定出口 IP 或 DNS 代理；不代理 UDP（QUIC 被阻断，回落到 TCP/TLS）。
- 不处理 LLM 请求语义：不做 prompt/response 解析、模型路由、负载均衡、Token 计费、内容审查或响应改写；LLM API 仅作为白名单目标走流式快速透传。
- 不在数据面加载用户提供的 WASM、Lua、JS 或通用表达式脚本。
- 不在 v1 实现交互式浏览器 SSO 同意流程（设计预留 `aegress-broker`，先支持无人值守联邦与预注册 refresh token）。

## 参与与反馈

当前最需要反馈的是 **待确认问题**（见 [设计 05 §9](docs/design/05-security-reliability-roadmap.md#9-待确认问题汇总)）与 [调研结论](docs/research/01-landscape.md)。方案确认后再开始 Go 控制面与 Rust 数据面的实现。

## License

[Apache-2.0](LICENSE)
