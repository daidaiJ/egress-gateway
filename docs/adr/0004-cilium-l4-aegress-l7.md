# ADR-0004：Cilium 负责 L3/L4 护栏，Aegress 负责 L7 与凭证经纪

- 状态：Proposed（Phase 0 设计评审中）
- 日期：2026-12-26
- 相关：[设计 00 §2、§6](../design/00-overview.md)、[设计 02 §3.9–§3.10](../design/02-policy-model.md)、[设计 04 §9](../design/04-control-plane-and-cilium.md)

## 背景

Aegress 运行在已有 **Cilium CNI** 的 Kubernetes 集群上，服务 Agent 沙箱与运行时。Cilium 已经提供成熟的：

- 基于 endpoint identity（Pod label）、CIDR、entity、service 的 L3/L4 allow/deny 策略与 default-deny；
- DNS 可见性与 `toFQDNs` 策略、metadata 阻断；`egressDeny` 拒绝策略（优先级高于所有 allow）；
- `CiliumEgressGatewayPolicy`：选择指定 Pod 经指定节点以稳定源 IP SNAT 出网；
- 但 Cilium **deny 策略不支持 L7 与 FQDN**，且其 L7 策略通过 per-endpoint Envoy 做 HTTP/DNS/Kafka 转发，语义是正则/扩展路径，无法承担“身份→凭证换取→精确请求头注入”的凭证经纪。

Aegress 的透明捕获需要在 Pod netns 内用 iptables 将流量 REDIRECT 到 `127.0.0.1:15001` 的 redirector sidecar，并把原始目的地址经 PROXY v2 发到 gateway 做 TLS MITM/passthrough。用户已明确：Cilium 提供基础 L4 网关层访问控制，Aegress 做 L7 策略/凭证，二者配合。

## 决策

1. **责任划分**：
   - **Cilium**：L3/L4 可达性（CNP allow/deny）、DNS、metadata 阻断、稳定出口 IP（`CiliumEgressGatewayPolicy`）、外层防绕过护栏。
   - **Aegress**：Pod 内透明拦截（init iptables + redirector）、TLS 终止/重签（MITM）与 passthrough、L7 白名单/黑名单（域名/路径前缀/method/MCP 工具级）、凭证换取/刷新/注入与可选发送方约束、L7 审计。
2. **托管沙箱 Pod 的 Cilium 基线策略**：`endpointSelector` 匹配 `aegress.io/injected: "true"` 的 CNP，egress 仅允许：
   - 到集群 DNS（kube-dns 53/TCP+UDP）；
   - 到 `aegress-system` 的 gateway Pod 15080（Service 模式为 gateway Pod label；node 模式需按 hostPort 行为放行节点地址，见第 5 点）；
   - 其余所有出站（含集群内其他 Service、公网、metadata）被 Cilium default-deny 丢弃；另配 `egressDeny` 显式拒绝 `169.254.169.254/32`、`fd00:ec2::254/128` 等 metadata CIDR 作为 defense-in-depth。
3. **Gateway Pod 的 Cilium 策略**：ingress 仅允许托管沙箱 Pod 到 15080（及监控命名空间到 15090/可选 15091）；egress 允许 DNS、到 controller `:10444` 的 mTLS 快照流、到上游/IdP 的 TCP 443（可按需以 `toFQDNs` 收紧）；gateway 不访问 Kubernetes API（无需 6443）。
4. **禁止对 Aegress 托管 Pod 叠加 Cilium L7 规则**（HTTP/Kafka/DNS L7 等）。Cilium L7 会在 Pod netns 安装指向自身 Envoy 的 iptables 重定向，与 `aegress-redirector` 的 15001 捕获冲突，导致双重解密/绕过/故障。Cilium L7 规则可继续用于非 Aegress 托管的普通负载。
5. **两种数据面模式与 Cilium 的协同**：
   - **Service 模式（`Deployment + ClusterIP Service`）为默认推荐**：sidecar 拨 `aegress-gateway.<ns>.svc:15080`，Cilium 对 Service 后端（gateway Pod）的策略匹配路径原生支持，风险最低。
   - **Node 模式（`DaemonSet + hostPort 15080`）** 作为低延迟/节点隔离选项：sidecar 拨 `<nodeIP>:15080`。Cilium 开启 `kubeProxyReplacement=true` 时，eBPF hostPort 可能在 socket 层完成转换，托管 Pod 出站 CNP 对节点 IP:15080 的匹配语义必须实测；若不符合预期，回退 Service 模式、Cilium Local Redirect Policy（LRP）或 hostNetwork + Cilium Host Firewall 方案评估后再启用。实测前 Helm 默认 `service`。
6. **稳定出口 IP**：`CiliumEgressGatewayPolicy` 选择 **gateway Pod**（label selector）而非业务沙箱 Pod，并绑定到带 `egress-gateway=true` 标签的出口节点（Service 模式通过 nodeSelector/affinity 把 gateway Pod 调度到出口节点）；`destinationCIDRs` 仅覆盖外部目标并排除集群/Servic CIDR。避免与 Cilium 不兼容特性叠加（kvstore identity、Cluster Mesh、CiliumEndpointSlice 等，按目标版本验证）。
7. **L4 deny 不可被 L7 allow 覆盖**：Cilium 的 drop 发生在数据包到达 Pod netns/redirector 之前或外层；Aegress 策略只能进一步收窄，不能放行 Cilium 拒绝的流量。gateway 自身仍对 loopback/link-local/metadata 目标做建连前拒绝，形成双层保护。
8. **Aegress 不重新实现 L4 防火墙、Egress IP 或 DNS 代理**；sandbox 出口域名解析保持集群 DNS，不做透明 DNS 拦截。

## 理由

- **各司其职、避免双重实现**：Cilium 的 L3/L4/DNS/Egress IP 经过大规模生产验证，Aegress 重做只会增加冲突面与运维负担；Aegress 聚焦 Cilium 缺失的 L7 deny、按域名/路径/method 的细粒度授权、凭证经纪与 MCP 工具级策略。
- **外层护栏消除 in-pod iptables 的信任假设**：Pod 内应用容器若被配置为 privileged/拥有 NET_ADMIN 就能改写自身 netns 的 iptables；Cilium CNP 在宿主机 eBPF 层强制只允许 DNS + gateway，使绕过网关直连外网在 L4 就失败，尤其保护 classic sidecar 模式下用户 init container 阶段与异常 Pod。
- **避免 Cilium L7 与 redirector 冲突**：Cilium L7 的 Pod 内重定向与 Aegress 的 15001 REDIRECT 无法共存；明确禁止叠加可避免难以排查的双重代理与解密错误。
- **稳定出口 IP 归属 gateway**：出口源 IP 应代表“Aegress 出口网关”而不是共享的沙箱 Pod，便于上游按 IP 建立信任与审计；把 SNAT 放在 gateway Pod 上符合代理架构。
- **Service 默认、Node 可选**：hostPort 在 Cilium eBPF 下的策略可见性存在不确定性；先用 Service 保证策略一致性，待 kind+Cilium 实测通过后再启用 node-local 低延迟模式，避免默认部署踩坑。

## 后果

- 正面：L4/L7 边界清晰；沙箱绕过路径被外层 CNI 堵死；metadata 有双重防护；Egress IP 稳定；两种部署模式同一套策略模型与证书体系。
- 负面/约束：
  - 部署必须同时提供并正确应用托管 Pod CNP（至少 egress 允许 DNS + gateway）；Helm 提供模板/可选自动管理（`cilium.managePolicies`），用户需按 namespace 配置。
  - 托管 Pod 访问任何**不经过 Aegress** 的集群内 L4 依赖都需要显式 CNP allow，否则会被 default-deny 拦截（文档需给出示例与取舍说明）。
  - Node 模式依赖 Cilium hostPort 行为验证；未通过前只能以 Service 模式交付低风险路径。
  - Cilium 版本功能依赖：`egressDeny`、`CiliumEgressGatewayPolicy`、DNS/L7 行为按目标版本 e2e 验证（建议 Cilium ≥1.15 作为验证基线，待确认）。
  - `CiliumEgressGatewayPolicy` 存在新 Pod 生效延迟、与部分高级 Cilium 特性不兼容的限制，需在运维文档中标注。
  - 沙箱到 gateway 的流量本身仍消耗集群网络一跳（Service 模式多一跳），带来可控延迟/带宽成本。
- 与其他组件的边界：Aegress 不做通用服务网格入口网关；LLM 调用以白名单授权后快速流式透传，内容治理不属于 Cilium 也不属于 Aegress。

## 考虑过的备选方案

| 方案 | 不采纳原因 |
| --- | --- |
| 全部使用 Cilium L7 策略（HTTP/Kafka/DNS） | Cilium deny 不支持 L7/FQDN（无法做 L7 黑名单）；无法实现凭证换取/注入；与 Pod 内 redirector 冲突；策略表达为 Envoy 正则/扩展，不符合 Aegress 的封闭类型化语义 |
| 仅 Pod 内 iptables + redirector，不依赖 Cilium CNP | 容器拥有 NET_ADMIN/privileged 或运行时被操纵时可绕过；classic sidecar 的 init 阶段无外层保护；缺少 metadata/Egress IP 能力 |
| Aegress 自己实现 L4 防火墙或 DNS 代理 | 与 Cilium 功能重复、性能与正确性风险大、策略冲突难以推理 |
| 使用 Istio sidecar/Envoy 做出口拦截与 mTLS | 引入 Envoy/WASM 生态与 xDS 复杂度；与 Cilium 数据面叠加；凭证经纪仍需外挂；与“Rust 原生数据面、无 WASM”决策冲突 |
| 只支持 Deployment+Service 模式 | 放弃低延迟、节点本地隔离场景；用户明确要求支持两种模式，故保留 node 模式并以实测决定默认值/回退 |
| 只支持 DaemonSet hostPort 模式 | hostPort 在 Cilium eBPF hostPort/kube-proxy replacement 下的策略语义不确定；缺少扩缩容/Pod 级弹性；故以 Service 为默认并保留 node 选项 |
| 由 Cilium `CiliumEgressGatewayPolicy` 直接选择沙箱 Pod | 出口 IP 归沙箱 Pod 所有，无法以 gateway 为统一信任边界；且新 Pod 生效延迟影响短生命周期沙箱 |

## 参考

- [调研：Cilium 能力与限制](../research/01-landscape.md)
- [设计 00 §6：与 Cilium 的分工](../design/00-overview.md)
- [设计 02 §3.9–§3.10：拦截配置与目标绑定](../design/02-policy-model.md)
- [设计 04 §9：Cilium 集成](../design/04-control-plane-and-cilium.md)
