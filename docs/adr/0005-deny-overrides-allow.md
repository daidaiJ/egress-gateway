# ADR-0005：策略语义采用 Deny 优先、Allow 叠加与默认拒绝

- 状态：Proposed（Phase 0 设计评审中）
- 日期：2026-12-26
- 相关：[设计 02](../design/02-policy-model.md)、[设计 04 §3、§6](../design/04-control-plane-and-cilium.md)、[设计 05 §2–§3](../design/05-security-reliability-roadmap.md)

## 背景

Agent 沙箱运行不可信代码，出站策略必须可预测、可审计、无误放行。参考实现中同时存在多种语义：

- **Istio AuthorizationPolicy**：CUSTOM > DENY > ALLOW，allow 叠加，存在 ALLOW 即 default-deny；
- **Cilium**：allow 叠加 + deny 优先（deny 仅 L3/L4，无 L7 deny）；被策略选中即 default-deny；
- **OpenShell**：无序规则、deny 优先、最具体 endpoint 决定协议；enforce/audit；默认拒绝；
- **OpenKruise Agents**：L4 有序白名单 + L7 优先级 profile；
- **kagent**：每个 destination 恰一条规则、精确优先、并列拒绝、默认拒绝；
- **agentgateway**：MCP 授权用 CEL allow/deny/require。

Aegress 需要一套对运维直观、对安全保守、且能与编译期凭证绑定校验结合的语义；同时用户明确要求 **L7 黑白名单** 与“设定上就是白名单”。另一项关键约束：LLM 流量不解析内容，只按白名单快速透传；凭证规则只能收窄不能授权。

## 决策

### 1. 默认拒绝，策略必选

- `EgressPolicy` 是 namespace 级资源，通过 `selector.serviceAccounts`（必填、非空）选择该 namespace 下的 ServiceAccount。
- 对某个已验证身份，取所有 `namespace` 相同且 `serviceAccount` 匹配的策略；**没有任何 `enforce` 策略选中 → 全部拒绝（`no_policy`）**。
- 存在 `enforce` 策略选中时：仅命中至少一条 `allow`（或受限 `passthrough`）且未命中任何 `deny` 的请求被允许；未命中任何规则 → 拒绝（`default_deny`）。
- 不存在 policy 级“默认放行”开关；需要宽放行必须显式写 wide allow 规则，且仍受 deny 覆盖。

### 2. 规则无序集合、Allow 叠加、Deny 绝对优先

- 同身份选中的所有 `enforce` 策略的全部规则构成无序集合；**deny 命中即拒绝**，与规则书写顺序、策略 `priority`、命中多少条 allow 无关。
- allow 规则求并集：多条 allow 命中时全部有效（对应引用的 credentialRuleSets 都参与后续凭证解析）。
- `priority` 仅用于在多个 `enforce` 策略中选出 `interception` 配置（以及诊断展示），**不影响 allow/deny 优先级**。
- 规则内 `match` 字段语义：不同字段 AND；同一字段列表内部 OR；字段省略/空列表 = 该维度不约束。
- 支持字段：`hosts`（精确、`*.` 单标签通配、`*`；不允许 IP 字面量与部分通配）、`pathPrefixes`（段边界前缀）、`methods`、`ports`、`destCIDRs`、`mcp.methods`、`mcp.tools`。
- 动作：`allow`（可引用 `credentialRuleSets` 与 `requireCredentials`）、`deny`（不引用凭证）、`passthrough`（仅 `hosts`/`ports`/`destCIDRs`/`destinationBinding`，允许透传但不注入凭证，且同样受 deny 覆盖与目标绑定约束）。

### 3. Audit 影子模式不授权

- 选中策略中 `enforcement: audit` 的只产生影子审计事件（`would_allow`/`would_deny`/`would_inject` 及规则名），**不授予访问、不拦截、不换取凭证、不调用 IdP**。
- 实际放行只由 `enforce` 策略决定；`audit` 用于切换前验证覆盖面与误杀。

### 4. TLS 预检保守判定

- Step 1：host-level deny（仅 hosts/ports/destCIDRs 条件且全部满足）→ 直接拒绝；
- Step 2：存在 host/port/dest 可能匹配的 allow，或带 L7 条件的 deny → 终止 TLS（MITM）进入完整 L7 评估；
- Step 3：passthrough（需目标绑定通过）→ 原始透传，不注入凭证；
- Step 4：其余 → 拒绝。
- 同一 host 同时有 passthrough 与 L7 规则时 L7 规则优先触发 MITM（passthrough 被“抢占”），编译期给出 warning；TLS 预检同样遵循 deny 优先。

### 5. 凭证规则必须被 allow 覆盖且只能收窄

- `CredentialRuleSet` → `CredentialSet` → `CredentialProvider` 四层模型中，`CredentialRuleSet` 匹配精确 host + scheme（默认 https）+ 段边界 pathPrefix + methods，可被多个 `EgressPolicy` 的 allow 规则复用。
- 凭证规则的 host 必须被同一 `EgressPolicy` 的某条 allow 规则覆盖，否则编译期 `Invalid`；`deny`/`passthrough` 规则不得引用凭证规则集；`requireCredentials: true` 仅允许出现在引用规则集的 allow 规则上。
- 凭证匹配按特异性选择（最长 pathPrefix → 显式 methods 优先于任意方法）；同特异性下给出不同 credentialSets 判为歧义（`Invalid`）。
- 凭据注入失败（换取失败、缺失、约束失败）一律 fail-closed（不转发上游），不降级为无凭证转发。

### 6. 无效配置不部分生效

- 策略引用的任一 `CredentialRuleSet`/`CredentialSet`/`CredentialProvider`/Secret 无效或缺失 → 该 `EgressPolicy` 标 `Invalid` 并**整体不参与编译**；该策略选择的服务账号按“无策略 → 默认拒绝”处理。
- 策略/规则集/凭证集/Provider 的字段校验失败都走同一原则，防止“误删凭证集后 allow 仍然放行但无凭证”的静默降级。

### 7. 目标绑定硬化（防止 SNI/Host 伪造）

- HTTPS MITM 依赖严格上游证书校验绑定 host；`passthrough` 与 host-based 明文 HTTP allow 必须配置 `destCIDRs` 非空或 `destinationBinding: resolveHost`（gateway 解析 host 并校验 `orig_dst.ip` 属于解析结果，失败 fail-closed）；否则规则 `Invalid` 或请求 `destination_unverified`。详见设计 02 §3.10。

### 8. LLM 白名单快速透传

- LLM API 是普通白名单目标：`EgressPolicy` 用 hosts + pathPrefixes + methods（可选凭证规则）授权，**不解析 LLM 语义**，命中 allow 后请求/响应体流式快速透传；仅当策略含 `mcp` 条件时按有界 JSON-RPC 对象读取 body。
- MCP：存在 mcp 规则时，JSON-RPC batch 直接 403；`mcp.tools` 非空只对 `tools/call` 且带字符串 `params.name` 生效；body 超限/非法 JSON 时带 mcp 条件的规则不命中（allow 不成立 → 默认拒绝）。

## 理由

- **与安全直觉和主流系统一致**：与 Istio DENY/ALLOW、Cilium deny-overrides 语义对齐，运维从现有系统迁移无需学习新优先级；黑名单永远生效，避免“更具体的 allow 意外覆盖 broad deny”。
- **沙箱场景的保守默认**：默认拒绝 + 无策略拒绝确保新沙箱/新 ServiceAccount 不会被默认为可出网；显式 allow 才授权，结合凭证规则只收窄不授权，杜绝“配了凭证规则就等于放行”。
- **可静态验证**：无序集合 + deny 优先 + allow 叠加在编译期与 PDP 都是简单集合运算，可写 property test 验证性质（加入 deny 永不改变拒绝；删除策略永不扩大权限等），也便于离线 `polict explain` 与审计归因。
- **避免有序规则的顺序事故**：有序 first-match 规则对规则顺序敏感，GitOps 合并/多团队编辑易产生意外放行；优先级覆盖（most-specific allow 可覆盖 deny 或反之）在多维 matcher（host × path × method × port）下难以定义清楚且易误用。
- **TLS 预检保守性保证不绕过**：任何可能需要 L7 判断的连接先终止 TLS 再完整评估；passthrough 作为显式受限动作，不与凭证注入混用，并通过目标绑定堵住 SNI 伪造外带。
- **凭证与授权解耦**：凭证规则只能被 allow 引用且 Host 必须可达，保证“能注入凭证的请求一定已经被出口白名单允许”，审计可解释“为什么放行/为什么注入”。
- **支持影子迁移**：`audit` 不产生真实换取与拦截，降低灰度观察成本；验证后再切 `enforce`。
- **LLM 路径确定性**：白名单授权后直接流式透传，不引入内容解析分支，策略语义、性能与内存可预测。

## 后果

- 正面：策略可预测、默认安全；黑名单不可被 allow 覆盖；编译期阻断凭证越权/歧义；审计事件能准确说明动作、规则与凭证名（不含值）；LLM 快速透传与安全白名单天然结合。
- 负面/约束：
  - 想允许某 host 的多数路径但排除少量路径时，需要显式写宽 allow + 精确 deny（不能依赖顺序“先放后拒”的局部逻辑）；文档与示例需清晰说明。
  - 规则集合无序意味着不能靠规则顺序表达例外；凭证规则的特异性选择只决定注入哪个 set，不改变 allow/deny 结果。
  - `audit` 策略不触发真实凭证换取，无法观察 IdP 失败率/延迟（需在测试/staging 用 `enforce` 观察或后续可选开关）。
  - 策略无效时整体拒绝可能导致切换期间的服务中断（安全优先）；需要控制器 events/status 与 `aegressctl` 帮助快速定位。
  - passthrough 与 host-based 明文 HTTP 的强制目标绑定会增加 DNS 解析依赖（`resolveHost` 模式）或配置约束（`destCIDRs`），不满足则规则 `Invalid`。
  - LLM 细粒度控制（模型、prompt 内容）不在范围内；需要者应使用外部 guardrail。

## 考虑过的备选方案

| 方案 | 不采纳原因 |
| --- | --- |
| 有序 first-match（防火墙风格） | 依赖规则顺序，多团队/GitOps 合并易产生意外放行/拒绝；审计难以解释；不适合声明式 CRD 组合 |
| 最具体匹配优先（host/path 越长优先级越高） | 多维 matcher 下“最具体”难以偏序比较；容易让精确 allow 覆盖 broad deny 或反之，产生安全盲区；增加心智负担与回归风险 |
| Allow 优先或 allow 覆盖 deny | 黑名单可被绕过，不符合安全预期；用户要求黑白名单同时生效时无法保证拒绝 |
| 默认放行 + 黑名单（显式关闭才拒绝） | 新沙箱/新 SA 默认出网，与不可信代码定位冲突；必须白名单默认拒绝 |
| CEL/表达式 allow/deny/require（agentgateway MCP authz 风格） | 表达能力强但不可静态穷举、有昂贵表达式 DoS 风险、调试困难；与 ADR-0002 无脚本/表达式决策冲突 |
| 策略级 defaultAllow 开关 | 易被误开导致全局放行；如需宽放行可显式写 wide allow 规则并接受审计 |
| 凭证规则独立授予出口权限 | 会造成“为注入凭证而放宽出口”；凭证必须挂靠在 allow 规则下且 host 可达校验 |
| Passthrough 仅按 SNI 允许任意目的地 | 客户端可伪造 SNI 连接攻击者 IP 外带数据；必须以 `destCIDRs` 或 `resolveHost` 绑定真实目的（§3.10） |
| 对 LLM 请求解析/改写/内容审查 | 扩大故障面、内存与延迟开销，超出 Aegress 范围；应由外部 guardrail/沙箱治理层承担 |

## 参考

- [设计 02：L7 策略模型与黑白名单语义](../design/02-policy-model.md)
- [设计 05 §3：Fail-closed 契约汇总](../design/05-security-reliability-roadmap.md)
- [调研：横向对比](../research/01-landscape.md)
