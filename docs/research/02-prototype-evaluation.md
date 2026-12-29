# 调研 02：方案.md 评估与最小原型对比验证

> 状态：阶段性评估（2026-12-29）。输入：`方案.md`、[设计 00-05](../design/00-overview.md)、[调研 01](01-landscape.md)。
> 原型代码：`prototypes/mini-gateway/`。验证环境：Ubuntu 24.04 测试机上的隔离 Docker 容器（NET_ADMIN，单容器网络命名空间），未在 k3s 集群创建任何资源。

## 1. 结论

1. **总方向正确，范围收窄到 80/443 透明纳管的 HTTP 层网关**：Pod init 的 iptables 把 80/443 DNAT/REDIRECT 到**本节点出口网关（DaemonSet，hostNetwork/hostPort）**；443 由网关读取 TLS ClientHello 的 SNI、现签叶证书完成 TLS 终止，80 直接按 HTTP Host 头处理，随后做 HTTP 层策略与凭证注入并重新发起上游连接。不需要 redirector、PROXY v2、TLV、自定义隧道或 `SO_ORIGINAL_DST`；**默认不需要边车**（iptables DNAT 到节点网关即可）；**仅当必须强制拦截所有出集群 L7 流量（HTTP、HTTPS、gRPC、WebSocket）**且需要本地强制检查时才额外注入轻量单一职责边车——它负责这四类出站 L7 的强制纳管（含非 80/443 端口）、TLS 终止、解析与策略执行；候选 Envoy 最小静态配置或 Rust 薄转发器，见 §5.1。
2. **`方案.md` 的转发细节有两处事实错误**，按它选型会在落地时踩坑：
   - **“DaemonSet 可直接用 iptables REDIRECT 把 Pod 流量交给 hostPort/hostNetwork 网关，保留 `SO_ORIGINAL_DST`”不成立**，但最终方案**不需要 `SO_ORIGINAL_DST`**：`SO_ORIGINAL_DST` 只在执行 REDIRECT/DNAT 的同一 network namespace 内有效；Pod netns 里 iptables DNAT 到节点网关后，网关只按 443 的 SNI / 80 的 Host 识别目标即可。原“必须 Pod 内 redirector + 隧道”的结论仅针对需要原始目的 IP 的通用透明代理；限定 80/443 HTTP 层后不需要 redirector。
   - **“Deployment+Service 经 SNAT 丢失真实源 Pod IP，无法鉴权”不成立**：本方案不靠源 IP 鉴权；身份优先用 Cilium identity/SPIFFE mTLS，过渡期可用节点本地 Pod IP→ServiceAccount 短期映射。节点级 DaemonSet 网关在 DNAT 后同样只看到节点侧流量，必须用工作负载身份而不是 Pod IP 作为长期唯一依据。
3. **80/443 透明方案不需要自定义隧道**：隧道（外层 TLS + PROXY v2 + 原始字节流）原本只用于跨 netns 传递原始目的地址/身份；限定 TCP 80/443 后，443 用 SNI、80 用 Host 即可识别目标，因此放弃隧道/redirector/PROXY v2/TLV，改为 Pod 内 iptables DNAT 到本节点网关 + 网关 SNI 现签叶证书终止 TLS。只有必须强制拦截所有出集群 L7 流量（HTTP、HTTPS、gRPC、WebSocket）且节点网关不适用时，才注入负责这四类 L7 强制纳管的轻量边车。

4. **优先采用开源底座，自研范围收窄到策略与凭证经纪**：
   - **agentgateway（Apache-2.0，Rust）作为首选节点网关底座**：官方文档支持显式 HTTP CONNECT、`dynamicCa` 按 hostname 现签叶证书、`backendTLS`、HTTP/2/gRPC、WebSocket 升级、external authorization（Envoy ext_authz gRPC 兼容 + HTTP）、backendAuth/token exchange/credential 注入。需 POC 验证透明 443 SNI 现签与 80 Host 双监听；节点级部署、SNI 路由、证书缓存与资源占用要实测。
   - **Envoy 作为对照/备选**：透明 TLS/HTTP 监听 + ext_proc/ext_authz + SDS 成熟；可做同条件基准或高 SLA 备选。
   - **Squid `ssl_bump` / mitmproxy**：只用于异常 TLS/透明 POC 对照；不计入生产数据面。
   - **Go mini-gateway 原型**：保留为协议对拍/CI 回归基线，可用于验证策略与凭证注入语义。
5. **自研最小原型可行**：Go 写的 mini-gateway 在隔离容器内完成了两套验证：早期透明隧道链路 14/14 通过；最终 **transparent 80/443 模式 6/6 通过**（iptables REDIRECT 443/80 → 网关：SNI 现签叶证书 + TLS 终止、HTTP/2 协商、HTTP 明文 Host、deny-overrides 策略、凭证 overwrite 注入、preflight 拒绝、审计事件）。叶证书 `CN=api.example.test` 且链到 workload root（`Verify return code: 0`）。
6. **落地建议**：**80/443 透明纳管 + 节点网关**。Pod init iptables DNAT 80/443 到节点 DaemonSet 网关；443 用 SNI 现签叶证书终止 TLS，80 用 Host；不需要 redirector/PROXY v2/自定义隧道。数据面首选 **agentgateway（Apache-2.0，Rust）**，Envoy 作为对照/备选；策略与凭证注入由进程外 extAuthz/适配器或 agentgateway 策略承接。高密度用 DaemonSet（hostNetwork/hostPort），多副本/双实例端口做 HA；默认不注入边车；仅在必须强制拦截所有出集群 L7 流量（HTTP、HTTPS、gRPC、WebSocket）且节点网关无法覆盖时，才注入轻量单一职责边车（Envoy 最小静态配置或 Rust 薄转发器，负责这四类 L7 的强制纳管、TLS 终止与策略执行）。Go 控制面不变。详见 §5。

## 2. 对 `方案.md` 的逐条核对

| 方案.md 论断 | 结论 | 依据 |
| --- | --- | --- |
| Deployment + Service 不能用 REDIRECT，需 CONNECT/SOCKS5/TPROXY | **不适用于 HTTP-only 最终方案**：Pod iptables DNAT 80/443 到节点网关，网关用 SNI/Host 识别目标，不需要原始目的 IP | 原型 transparent 模式 6/6：同 netns REDIRECT 443/80 后按 SNI/Host 完成策略与注入 |
| DaemonSet 可直接 iptables REDIRECT 到 hostPort 保留 `SO_ORIGINAL_DST` | **SO_ORIGINAL_DST 确实不跨 netns**，但本方案 80/443 只用 SNI/Host，不需要读取原始目的 | 原型 transparent 模式不读取 `SO_ORIGINAL_DST`（仅用于日志的旧路径已不依赖） |
| Deployment + Service 经 SNAT 丢失真实源 Pod IP，鉴权受影响 | **不适用于本设计**：身份用 TLV `0xE0` 内的短 TTL JWT（`system:serviceaccount:ns:sa`）本地验签，不用源 IP | 原型 `identity_invalid` / `no_policy` / 正常放行均只依赖 JWT |
| DaemonSet 天然保留真实源 Pod IP，可用 Informer 缓存 Pod IP 匹配凭证 | **不推荐**：Pod IP 会复用、Informer 有延迟、Pod 生命周期短；用 JWT 更稳，且与 Deployment 模式统一 | 现有设计 01 §1.4；原型无 Pod IP 依赖 |
| Envoy `original_dst` + `ORIGINAL_DST` cluster 可承接沙箱 REDIRECT | **仅同 netns 可行**；跨 Pod 需先把原始目的封装进连接再交给 Envoy，Envoy 需要额外的外层终结器 | 原型环境验证：Envoy 15081 的 PROXY v2 + TLV 可读出；15082 的“TLS 内再 PROXY v2”被 reset |
| Envoy `ext_proc` 回调凭证服务，可直接拿 `downstream_remote_address` 做租户校验 | 可实现，但每请求多一跳 RPC；`downstream_remote_address` 仍是 PROXY v2/SNAT 后的地址，应使用 TLV 中的 JWT 身份，且需自建 ext_proc 服务 | Envoy 文档 + 本次 TLV 解析验证 |
| mitmproxy transparent 模式适合初期快速验证 | **适合验证**，不适合长期运行：Python 性能/内存、策略与凭证经纪需另写 addon、无 K8s 原生模型 | 与设计 03 的性能/有界目标对比 |
| agentgateway / Higress（Envoy 内核）作为集中式网关 | **事实修正**：agentgateway 是 Rust 数据面；Higress 基于 Envoy，扩展靠 WASM 插件 | 本轮检索与项目文档；与 ADR-0002 无 WASM 决策冲突 |
| 防回环 `-m owner --uid-owner`；防绕过 fail-closed（含 metadata、IPv6、DNS） | **正确**：原型用 UID + `SO_MARK` 双重 RETURN 防回环，并验证 metadata 地址在网关侧被 `destination_blocked` 拒绝 | 原型 e2e case 8；现有设计 05 §3 fail-closed 表 |
| CA 私钥只放网关，不能给沙箱 | **正确**：原型用同一容器目录模拟 PKI，未做文件系统隔离；生产应按设计 04/05 由网关内存持有 MITM 中间 CA 私钥、沙箱只信任 workload 根公钥 | 现有设计 04 §5/§8、05 T1/T6 |

## 3. 最小原型对比验证

### 3.1 最终采用的原型验证范围

| 实现 | 角色 | 验证内容 | 结论 |
| --- | --- | --- | --- |
| **mini-gateway（Go 原型，`--mode transparent`）** | 主验证对象 | Pod 内 iptables REDIRECT 443/80 → 节点网关（443/15080、80/15081）→ 443 用 ClientHello SNI 现签叶证书并终止 TLS → HTTP/1.1/HTTP/2 → L7 策略/凭证注入 → 上游；80 按 Host 明文处理 | 6/6 断言通过；SNI 叶证书链校验通过 |
| Envoy 1.36 | 历史边界对照 | PROXY v2/TLV 解析与 listener filter 顺序 | 仅说明早期隧道形态不可直接用 Envoy listener 解析；最终 80/443 方案不再依赖隧道 |
| mitmproxy | 历史备选 | 透明 POC | 仅脚本级，不进入选型 |

> 说明：早期曾验证“Pod 内 redirector → TLS 隧道 + PROXY v2/TLV `0xE0` JWT → 网关”的 14/14 场景；该方案已被 80/443 透明节点网关替代（无需 `SO_ORIGINAL_DST`、隧道、redirector）。旧脚本已从仓库移除，避免误导。

### 3.2 80/443 透明模式验证（6/6 通过）

环境：Alpine 3.20 容器，`--cap-add NET_ADMIN,NET_RAW`；网关与上游以非 root 用户 `gwuser` 运行（iptables `--dport 443/80` 对非网关 UID 生效；网关出站 UID RETURN 免回环）。客户端为容器内 curl，信任 workload root CA。

| # | 场景 | 结果 |
| --- | --- | --- |
| 1 | HTTPS 443，POST `/v1/echo`，伪造 `Authorization: Bearer FAKE` | SNI 现签证书、TLS 终止；上游收到 `Bearer REAL-OPENAI-TOKEN`，伪造值被剥离 |
| 2 | HTTPS 443，`curl --http2` | 协商到 `HTTP_VERSION=2`（覆盖 gRPC 传输基础），凭证注入正常 |
| 3 | HTTPS 443，`DELETE /v1/echo` 未匹配 allow | 403 `default_deny` |
| 4 | HTTPS 443，host-level deny 的 `blocked.example.test` | TLS 预检阶段连接关闭（无证书签发），不进入 HTTP |
| 5 | HTTP 80，GET `/health` | 按 Host 识别，200 放行 |
| 6 | HTTP 80，DELETE `/v1/echo` | 403 `default_deny` |
| 7 | 额外校验 | 叶证书 `subject=CN=api.example.test`，`Verify return code: 0 (ok)`，链到 workload root |

审计日志包含 `orig_dst`（由同 netns 的 `SO_ORIGINAL_DST` 仅作日志补充，策略不依赖）、`sni`、`host`、`subject`、`rule`、`credential`、`status`、`bytes`。

未在原型中端到端验证、列入 Phase 1 的项：WebSocket Upgrade 透传、真实 gRPC 上游（HTTP/2 trailers）、TLS 客户端不发送 SNI 的拒绝路径、HTTP/2 后端、证书缓存与轮转压力、双节点网关 HA。

## 4. 资源占用与清理

- 所有验证在 Ubuntu 测试机的 Docker 容器/临时网络内完成：容器 `aegress-poc-e2e`、`aegress-bench`、`env-echo`、`env-envoy` 均为 `--rm`/已 `docker rm -f`；临时网络 `aegress-poc`、`aegress-eval` 已删除；`/tmp/aegress-poc` 已清理。
- **k3s 未被占用**：本次没有在 k3s 创建 namespace、Pod、Service、ConfigMap 或镜像；已用 `kubectl get ... -A` 复核无 `aegress` 相关资源。仓库根目录 `logs/` 是 ssh-mcp 的本地日志（当前被服务进程占用，未纳入提交）。

## 5. 落地选型与后续路线

### 5.1 架构基座（建议）

**最终简化范围（80/443 透明纳管）**：

- **流量捕获**：Pod 启动时在自身 netns 用 iptables DNAT/REDIRECT 把 TCP 80/443 送到本节点出口网关（DaemonSet，hostNetwork/hostPort；443→网关 TLS 监听端口如 15080，80→网关 HTTP 监听端口如 15081）。网关只处理 TCP 80/443；其他端口/协议的策略与纳管暂不做，后续按需扩展组件。
- **目标识别**：443 读取 ClientHello 的 SNI，80 读取 HTTP `Host` 头；**不需要 `SO_ORIGINAL_DST`、PROXY v2、TLV、redirector 或自定义隧道**。无 SNI 的 HTTPS 或非法 Host 默认拒绝（fail-closed）。
- **TLS 终止**：网关用内部 CA 按 SNI 现签叶证书（缓存 + TTL）终止 TLS，再按 HTTP/1.1、HTTP/2（gRPC）、WebSocket Upgrade 做 L7 策略、凭证注入后重新发起到上游的 TLS/HTTP 连接（`backendTLS`）。证书私钥只在网关侧；沙箱只信任 workload 根 CA 公钥。
- **身份**：透明模式没有 redirector 携带 JWT，身份来源优先用 Cilium/节点侧可验证的工作负载身份（如 Cilium identity、SPIFFE mTLS）；过渡期可用节点本地 Pod IP→ServiceAccount 映射做短期缓存，需接受 Pod IP 复用风险并尽快替换。策略模型仍按身份 + host + path + method 生效。
- **边车代理（仅例外情况）**：**默认不需要边车**——Pod 内 iptables DNAT 80/443 到节点网关已经完成默认 HTTP/HTTPS 纳管，这是默认形态；覆盖的应用层协议是 **HTTP、HTTPS、gRPC、WebSocket**（后续扩展其他应用协议时按需加适配器）。**只有当“必须强制拦截所有出集群 L7 流量”（HTTP、HTTPS、gRPC、WebSocket，含非 80/443 端口；不允许任何 Pod 绕过）且节点网关无法覆盖时，才额外注入边车代理**；边车职责单一、必须轻且快：在 Pod 本地承接这四类出站 L7 的强制纳管、TLS 终止、SNI/Host/HTTP2/WS 解析与策略执行，放行后转到节点网关或出口；不承担凭证存储、不做重插件。候选：**Envoy 最小静态配置**（不使用 xDS/Istio 默认过滤器栈；精简 HCM + TLS/HTTP2/WebSocket 过滤链，关闭 admin/精简 stats、降低 `--concurrency`）与 **Rust 薄 L7 转发器**（复用网关工作区，tokio/hyper + rustls，只做 HTTP/HTTPS/gRPC/WS 纳管与转发）。控制面只在策略显式要求强制 L7 全量拦截时才注入边车；否则零额外容器。
- **部署与 HA**：节点网关用 DaemonSet（hostNetwork 或 hostPort），高密度复用证书缓存/上游连接池/策略快照；每节点跑两个实例（不同端口）或由 Service/LB 做多副本高可用。Pod 内 iptables 指向节点 IP 的网关端口；网关自身出站流量不在 Pod netns，不会回环。Cilium CNP 阻断沙箱除 DNS/网关端口外的直连出口。

| 层 | 选择 | 理由 |
| --- | --- | --- |
| 流量捕获 | **Pod init iptables DNAT/REDIRECT 80/443 → 本节点网关端口** | 只做 80/443；无需原始目的 IP，SNI/Host 足够；比 redirector/隧道方案少两层组件 |
| 网关形态 | **DaemonSet（node-local，hostNetwork/hostPort）**；多副本或双实例端口做 HA | 节点级共享证书缓存/连接池/策略；本机流量不出节点；故障域按节点 |
| HTTP 层处理 | **443：SNI 现签叶证书 + TLS 终止 + HTTP/1.1/HTTP/2/WS**；**80：HTTP Host 解析** | 覆盖 HTTP/HTTPS、gRPC、WebSocket；HTTP-only 控制面 |
| 数据面底座 | **agentgateway（Apache-2.0，Rust）为首选**；备选 Envoy（透明 TLS/HTTP 监听 + ext_proc） | agentgateway 有 `dynamicCa` 现签叶证书、`backendTLS`、HTTP/2、gRPC、WebSocket Upgrade、extAuthz、credential injection；需 POC 验证 SNI 路由与 80/443 双监听；Envoy 作为成熟对照/备选 |
| 身份 | Cilium identity / SPIFFE mTLS（推荐）；过渡期节点本地 Pod IP→SA 缓存 | 没有 redirector 携带 JWT；不用源 IP 作为长期唯一依据 |
| 控制面 | Go（CRD、Webhook 注入 iptables/信任 CA、快照推送、凭证刷新单写者） | 现有设计 04 不变；去掉隧道相关字段 |
| 凭证经纪 | 进程外适配器或 agentgateway 策略：staticSecret、OAuth2 client credentials、race 8693 token exchange、refresh 单写者 | 凭证不落沙箱；与 ADR-0002/0003 一致 |
| 边车代理 | **默认不注入**（Pod iptables DNAT 80/443 → 节点网关即可）；**仅当必须强制拦截所有出集群 L7 流量（HTTP、HTTPS、gRPC、WebSocket，含非 80/443 端口）**且节点网关无法覆盖时注入；边车做这四类 L7 的强制纳管（TLS 终止、SNI/Host/HTTP2/WS 解析、策略执行、转发到节点网关/出口或拒绝）；候选 **Envoy 最小静态配置**（Phase 1 先行）或 **Rust 薄 L7 转发器**（高密度备选） | 避免默认多一个容器；只有“所有出集群 L7 流量必须本地强制拦截”这一例外才支付边车成本 |
| 参考/对照 | Envoy（对照）、Squid/mitmproxy（异常 TLS POC）、Go mini-gateway（协议对拍） | 不做默认数据面 |

**为什么默认不用边车**：Pod 内 iptables DNAT 80/443 已经把出站 HTTP/HTTPS 流量导向节点网关；TLS 终止、SNI 现签、策略与凭证注入都在节点网关完成。默认再加一个边车只是重复 80/443 的 L7 处理，没有功能收益，还增加每 Pod RSS、启动延迟和运维面。所以边车只在“策略要求强制拦截所有出集群 L7 流量（HTTP、HTTPS、gRPC、WebSocket，含非 80/443 端口，不能有任何旁路）、必须在 Pod 本地强制检查后才放行”的例外场景使用。

**边车代理轻量化边界（Phase 1 验证项）**：

- 职责单一：**Pod 内全部出站 L7（HTTP、HTTPS、gRPC、WebSocket）→ 本地边车做 TLS 终止、解析与策略执行 → 节点网关/出口或按策略拒绝**；不做凭证存储、不跑重策略插件。
- 配置只读、静态：由控制面下发 ConfigMap/Secret 注入；不在边车加载凭证或策略 CRD；不启用 ext_proc、不注入 Istio 默认遥测/wasm 过滤器。
- 对比指标：单 Pod 边车 RSS（目标远低于默认 Istio sidecar）、冷启动时间、p99 延迟、连接数上限、CPU 占用；Envoy 与 Rust 薄转发器同条件实测后再定默认。若 Envoy 超预算，默认切 Rust 薄转发器。

**原型验证补充（transparent 模式）**：mini-gateway 的 `--mode transparent` 使用双监听（443→15080、80→15081），同 netns iptables REDIRECT 将 443/80 分别送到对应端口；443 读取 SNI 并现签叶证书、HTTP/2 协商、策略/凭证注入，80 走明文 HTTP Host 解析。e2e 6/6 通过（HTTPS POST 凭证替换、HTTP/2 协商、HTTPS 403、blocked 主机 TLS 预检拒绝、HTTP/80 放行、HTTP/80 拒绝；另验证叶证书 `CN=api.example.test` 且链到 workload root，`Verify return code: 0`）。策略层不依赖 `SO_ORIGINAL_DST`（仅审计日志可选读取）；WebSocket Upgrade 与真实 gRPC 上游转发尚未在原型中端到端验证，列入 Phase 1 POC 验收。

**为什么 DaemonSet 适合高密度沙箱**：

- **节点级共享**：叶证书缓存、上游连接池、快照与策略编译结果、审计缓冲在每节点只一份，不随沙箱数量线性增长；Service 模式下多副本同样共享，但每连接多一次跨节点负载均衡跳数且故障域更大。
- **零跨节点延迟与流量**：Pod 内 iptables 直接 DNAT 到本机节点网关，流量不出节点，适合大量短生命周期沙箱的并发握手与长连接。
- **故障隔离**：单节点网关故障只影响本节点新连接；双实例端口或 Service 兜底可缩短恢复时间。
- **高密度约束**：每节点连接数/文件描述符/`net.core.somaxconn`、证书签发速率需按节点容量统一预算；node 网关（hostNetwork/hostPort）需在目标 Cilium 版本验证 CNP 匹配与 hostPort 行为。
- **HA 配置要点**：每节点两个网关实例（如 15080/15081）+ Pod 内 iptables 端口列表或健康切换；滚动升级 `maxUnavailable: 0`；节点维护前确认另一实例就绪。若采用 hostNetwork 单实例，则节点故障期间新连接 fail-closed，由 CNP 阻断直连旁路。

### 5.2 后续落地路线

1. **Phase 0.5（本次已交付）**：transparent 80/443 原型（`--mode transparent`，6/6 e2e + SNI 叶证书链校验）；`e2e/run-e2e.sh` 接入 CI（Docker-in-Docker 或 privileged runner）。
2. **Phase 1（MVP，建议 3~4 周）**：
   - 控制面 Go：`EgressPolicy` / `CredentialProvider` / `CredentialSet` / `CredentialRuleSet` CRD、Webhook 注入 iptables 与信任 CA、CA/证书、快照编译与 gRPC 推送（先单副本+本地文件/内存快照即可）。
   - 数据面：先做 **agentgateway 节点网关 POC**：443 SNI 现签叶证书（`dynamicCa`）+ TLS 终止 + HTTP/1.1/HTTP/2/WebSocket，80 明文 Host 处理；外部 extAuthz/凭证适配器接管 deny-overrides 策略与凭证注入；用本次 e2e 场景验收。Envoy 作为对照。
   - K8s 端到端：在 kind/k3s 上验证 **Pod init iptables DNAT 80/443 → 节点 DaemonSet 网关（hostNetwork/hostPort）** 拓扑；证书现签与缓存、HTTP/2 gRPC 与 WebSocket 端到端、Cilium CNP 阻断旁路、双实例 HA 与滚动升级。
3. **Phase 1.5（加固与边界测试）**：
   - 引入业界对照边界用例：agentgateway（dynamicCa/transparent TLS、token exchange/DPoP/MCP 语义）、Envoy（transparent TLS/HTTP 监听 + ext_proc 对照）、Squid/mitmproxy（异常 TLS 脚本对照）；覆盖无 SNI/非法 Host、QUIC/UDP443、IPv6、metadata、直连 IP、SNI/Host 伪造、DNS 重绑定、chunked 走私、401 刷新重放、SSE/HTTP2、慢连接/大 header。
   - 压测与长稳：agentgateway、Envoy+ext_proc 与 Go 原型的 RSS/CPU/p99/连接数/证书缓存命中对比，补齐设计 03 §12 目标。
4. **Phase 2**：凭证经纪扩展（OAuth2 client credentials、refresh token 单写者、DPoP/mTLS 发送方约束、WAG 实验）、多租户分片与审计、大规模快照增量推送。

### 5.3 需要确认/规避的点

- **不要**在节点上直接改节点级 iptables；iptables 规则只放在 Pod netns 内（init 容器建立），由 Cilium CNP 保护网关 Pod 与阻断沙箱旁路。网关可用 hostNetwork 或 hostPort 部署，需在目标 Cilium 版本验证 CNP/hostPort 行为。
- **不要**再引入跨 netns 隧道/redirector/PROXY v2：80/443 只需 SNI/Host；只有后续扩展到非 80/443 或非 HTTP 协议时才评估新组件。
- **不要**在 v1 引入 WASM/CEL 插件承载凭证逻辑（与 ADR-0002 冲突，且凭证会进入插件内存）。
