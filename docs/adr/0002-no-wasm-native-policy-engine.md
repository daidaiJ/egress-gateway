# ADR-0002：数据面不引入 in-process WASM / 动态脚本，采用原生类型化策略引擎

- 状态：Proposed（Phase 0 设计评审中）
- 日期：2026-12-26
- 相关：[设计 02 §1](../design/02-policy-model.md)、[设计 03 §9](../design/03-data-plane.md)、[设计 05 §2](../design/05-security-reliability-roadmap.md)

## 背景

部分开源网关（如 Higress）通过 Proxy-Wasm 或类似 WASM 插件在数据面进程内加载第三方策略/扩展代码，以获得强生态扩展性。Aegress 的场景是 **Agent 沙箱与运行时出口**，gateway 进程长期驻留（7×24），内存中持有多种上游凭证（access token、client secret、DPoP 私钥、mTLS 客户端证书等），并同时服务多个租户的沙箱流量。用户明确要求规避 in-process WASM/动态插件在长期运行中的不稳定性。

已知的 in-process WASM/脚本插件风险：

- WASM 线性内存增长、碎片化、实例复用/回收策略复杂，长期运行易出现 RSS 缓慢上涨与 OOM；
- 插件 trap/panic、宿主 ABI 不匹配、阻塞宿主函数、无限循环会波及同进程所有租户；
- VM/实例创建销毁、配置热更新存在共享可变状态并发 bug；热更新难以做到整体原子；
- 插件与宿主同进程，若可访问请求/响应/凭证上下文，则凭证边界模糊；
- 插件与 ABI/SDK 版本耦合，升级回归成本高；
- 运行时表达式/脚本（如 CEL/Rego/Lua）虽然灵活，但把策略语义变成不可静态穷举的程序，增加审计、性能与拒绝服务（昂贵表达式）风险。

## 决策

1. **数据面（Rust gateway/redirector/init）不加载任何用户提供或进程内动态执行的代码**：不使用 WASM（含 Proxy-Wasm）、Lua、JavaScript、CEL、Rego、动态库 `dlopen`、模板表达式引擎或正则热路径。
2. **策略引擎是封闭、非图灵完备、强类型的原生 Rust 匹配器**：
   - 匹配维度：host（精确、`*.` 单标签通配、`*`）、scheme、路径段边界前缀、method、port、destCIDR、TLS 预检条件、MCP JSON-RPC method 与 tool 名（精确/简单前后缀通配）；
   - 语义固定为 allow / deny / passthrough + `audit` 影子模式，**deny 优先、未匹配默认拒绝、无策略拒绝**（ADR-0005）；
   - 凭证绑定规则（Provider → Set → RuleSet → allow 引用）在 Go 控制面编译期做引用/冲突/可达性校验，产出版本化快照。
3. **LLM 流量不做语义处理**：LLM API 只作为白名单目标（host/path/method + 可选凭证注入），请求/响应体流式快速透传；不解析或改写 prompt/response（ADR 范围声明）。
4. **扩展通过发版的新原生模块完成**：新凭证协议/匹配维度以编译进二进制的 Rust 模块（Cargo feature 或内置实现）随版本发布，经代码评审、单测、property test、fuzz、benchmark；集群侧只下发数据（配置/Secret 值/策略），不下发可执行代码。
5. **外部扩展的演进边界**：若将来必须支持第三方动态扩展（如内容脱敏/外部风控），采用**进程外 gRPC 扩展**（独立 Deployment、独立资源配额、严格超时、熔断、显式配置 fail-open/fail-closed），扩展崩溃不影响 gateway；v1 不提供该扩展点。
6. **热更新模型**：策略/凭证/证书变化经内容寻址分块快照 + `SnapshotManifest` 提交 + `ArcSwap` 原子替换（未变化块复用、只传脏块），不做细粒度可变全局状态或 per-plugin 实例管理。

## 理由

- **长期稳定性优先**：沙箱场景高周转、流量持续、凭证高价值；RSS 缓慢上涨、插件 trap、慢消费者、锁竞争都是不可接受的生产风险。有界数据结构 + 类型化匹配器 + 分块快照原子切换的可预测性远高于动态插件。
- **凭证边界清晰**：PDP（`aegress-policy`）与 CDP（`aegress-credential`）分 crate，PDP 类型中没有任何 secret 类型；若允许第三方代码在进程内执行，就必须向插件暴露请求上下文甚至凭证，破坏最小暴露面。
- **可验证性**：封闭类型化匹配器可以穷举测试维度、写 property test（如路径规范化幂等、deny-overrides 性质）、fuzz 解析器、基准锁定性能；任意脚本/表达式无法在编译期分析资源消耗与语义。
- **需求是有限的**：Agent 沙箱出口的核心需求——精确域名/子路径/方法白名单、MCP 工具级黑白名单、token exchange/refresh 凭证注入、审计——可以在原生 Rust 中完整表达；扩展速度的代价通过发版节奏与内部库复用控制，属于有意取舍。
- **安全审计与合规**：集群中运行的数据面二进制来自受控构建（可 SBOM/签名），不存在运行时从 ConfigMap/CRD 注入逻辑代码的通道，降低“策略配置面变成代码执行面”的风险。

## 后果

- 正面：内存与延迟可预测；无 WASM/脚本运行时依赖；策略语义清晰可审计；PDP/CDP 边界稳定；fuzz/soak 可覆盖全部行为。
- 负面/约束：
  - 新增未预见的策略维度或凭证协议需要修改 Rust 代码并发版，不能由用户自行上传插件；
  - 某些长尾协议（GraphQL field、SQL 语义、任意 header 正则、模型路由）不支持；
  - 若业务确实需要定制逻辑，需部署外部系统或等待进程外扩展机制（Phase 2 评估）。
- 与现有生态的关系：Aegress 不试图成为通用 API 网关/服务网格数据面；Cilium 已覆盖 L3/L4 与部分 L7（HTTP/DNS 等），Aegress 只补充 Cilium 无法提供的 L7 deny/凭证经纪/MCP 工具级策略（ADR-0004）。

## 考虑过的备选方案

| 方案 | 不采纳原因 |
| --- | --- |
| Proxy-Wasm 插件（Higress 风格） | 线性内存长期增长/碎片、插件 trap 波及同进程、ABI/生命周期复杂、凭证上下文泄露面大；与长期运行高价值网关目标冲突 |
| 嵌入 Lua/JS 脚本引擎 | 同样存在 GC/内存不可控、CPU 配额/无限循环、凭证暴露；脚本策略难静态验证 |
| CEL / Rego 等声明式表达式 | 表达能力过强、成本/复杂度不可静态穷举（昂贵表达式 DoS）、语义难统一；MCP/凭证绑定难以表达；调试/审计负担大 |
| 正则匹配器 | 回溯/编译成本、ReDoS 风险、匹配语义不透明；用段边界前缀 + 精确/单标签 host + 简单 glob 已覆盖需求 |
| 运行时动态库（`.so`/`dylib`） | ABI 不稳定、崩溃带崩进程、签名/兼容性复杂、Rust unsafe FFI 风险 |
| 进程外扩展作为唯一扩展方式 | 增加延迟与运维复杂度；v1 核心需求均可原生实现，进程外扩展保留为 Phase 2 的受控演进选项 |

## 参考

- [设计 02：L7 策略模型与黑白名单语义](../design/02-policy-model.md)
- [设计 03 §9：为什么不采用 in-process WASM / 动态插件](../design/03-data-plane.md)
- [ADR-0005：deny 优先、allow 叠加与默认拒绝](0005-deny-overrides-allow.md)
