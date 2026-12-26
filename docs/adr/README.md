# Aegress 架构决策记录（ADR）

> 状态说明：`Proposed` = 提案待评审；`Accepted` = 已批准并作为实现依据；`Superseded` = 被后续 ADR 取代。当前仓库处于 Phase 0（调研与设计 RFC），全部 ADR 状态为 Proposed。

| ADR | 标题 | 状态 | 决策摘要 |
| --- | --- | --- | --- |
| [0001](0001-go-control-plane-rust-data-plane.md) | Go 控制面 + Rust 数据面，经 mTLS gRPC watch 推送块级增量快照 | Proposed | Go 负责 K8s API/CRD/Webhook/CA/编译/Refresh 单写者；Rust 负责 gateway/redirector/init；数据面不访问 K8s API，订阅 mTLS gRPC 双向流 `WatchSnapshots`：内容寻址分块（POLICY/CREDENTIAL/CREDENTIAL_TOKEN/IDENTITY_JWKS/GATEWAY_TLS）+ zstd 压缩 + `SnapshotManifest` 提交，只发缺失脏块（ACK/NACK、缺块补发、心跳、`valid_until` 过期 fail-closed） |
| [0002](0002-no-wasm-native-policy-engine.md) | 数据面不引入 in-process WASM / 动态脚本，采用原生类型化策略引擎 | Proposed | 无 WASM/Lua/JS/CEL/正则热路径；策略为封闭强类型匹配器；新协议以原生 Rust 模块发版；外部扩展仅考虑进程外 gRPC（Phase 2）；LLM 流量只做白名单流式快速透传 |
| [0003](0003-identity-and-credential-brokerage.md) | 身份与凭证经纪（PDP/CDP 分离、Model A 与可选发送方约束） | Proposed | 默认 K8s projected SA token JWT + 本地 JWKS 验签（兼容 SPIFFE/OIDC）；CB4A Model A；PDP 不含凭证类型；Provider→Set→RuleSet→Allow 引用；Refresh token 由控制面 leader 单写者刷新；`senderConstraint: none\|dpop\|mtls` 默认关闭、启用 fail-closed、证明密钥/证书仅在 CDP 内存 |
| [0004](0004-cilium-l4-aegress-l7.md) | Cilium 负责 L3/L4 护栏，Aegress 负责 L7 与凭证经纪 | Proposed | 托管 Pod CNP 仅允许 DNS + gateway 15080；metadata deny；不对托管 Pod 叠加 Cilium L7；`CiliumEgressGatewayPolicy` 选择 gateway Pod 做稳定出口 IP；Service 模式为默认，Node (DaemonSet hostPort) 模式待 kind+Cilium 实测后启用 |
| [0005](0005-deny-overrides-allow.md) | 策略语义采用 Deny 优先、Allow 叠加与默认拒绝 | Proposed | 规则无序集合；deny 绝对优先；allow 叠加；未匹配/无策略默认拒绝；`audit` 不授权不换取；凭证规则只能被 allow 引用且 host 可达；无效配置不部分生效；passthrough/明文 HTTP 需目标绑定（`destCIDRs` 或 `resolveHost`）；LLM 白名单快速透传 |

## 相关设计文档

- [设计 00：总体架构与请求全链路](../design/00-overview.md)
- [设计 01：域内身份验签与凭证经纪](../design/01-identity-and-credentials.md)
- [设计 02：L7 策略模型与黑白名单语义](../design/02-policy-model.md)
- [设计 03：Rust 数据面、透明拦截与长期运行稳定性](../design/03-data-plane.md)
- [设计 04：Go 控制面、gRPC 快照推送与 Cilium 集成](../design/04-control-plane-and-cilium.md)
- [设计 05：安全、可靠性与路线图](../design/05-security-reliability-roadmap.md)

## 新增 ADR 约定

- 文件命名：`NNNN-kebab-case-title.md`（四位递增编号）。
- 结构：背景、决策、理由、后果（正/负）、考虑过的备选方案、参考。
- 任何改变上述 5 项决策的提案都需要新的 ADR，并在原 ADR 状态中标记 `Superseded`（或补充修订记录）；评审通过后把状态改为 `Accepted`。
- 待确认问题的最终结论会回写到设计文档与对应 ADR 的决策/后果部分，保持文档与实现一致。
