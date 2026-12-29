# 调研 02：方案.md 评估与最小原型对比验证

> 状态：阶段性评估（2026-12-29）。输入：`方案.md`、[设计 00-05](../design/00-overview.md)、[调研 01](01-landscape.md)。
> 原型代码：`prototypes/mini-gateway/`。验证环境：Ubuntu 24.04 测试机上的隔离 Docker 容器（NET_ADMIN，单容器网络命名空间），未在 k3s 集群创建任何资源。

## 1. 结论

1. **总方向正确**：把出口策略与凭证经纪做成独立网关（Deployment + Service 或 DaemonSet），不与沙箱共享进程，符合现有设计。**范围限定为 HTTP 层（HTTP/HTTPS、WebSocket、gRPC）**；**针对高密度沙箱，推荐 DaemonSet（node-local）作为默认形态**，入口优先显式 HTTP 代理（`HTTP_PROXY`/`HTTPS_PROXY`）；节点级 iptables 透明转发不是默认、v1 不做（理由见 §5.1）。
2. **`方案.md` 的转发细节有两处事实错误**，按它选型会在落地时踩坑：
   - **“DaemonSet 可直接用 iptables REDIRECT 把 Pod 流量交给 hostPort/hostNetwork 网关，保留 `SO_ORIGINAL_DST`”不成立**。`SO_ORIGINAL_DST` 只在执行 REDIRECT/DNAT 的同一 network namespace 内有效；Pod netns 里的 REDIRECT 只能送到 Pod 内监听地址，送到节点的 hostPort 连接已丢失原始目的。跨 netns 时必须在 **Pod 内 redirector** 读取原始目的，再交给网关。这个“交给网关”的链路可以是自定义隧道，也可以改成显式 CONNECT/SOCKS5 或同 netns sidecar；自定义隧道是可选适配器，不是性能组件。
   - **“Deployment+Service 经 SNAT 丢失真实源 Pod IP，无法鉴权”不成立**。身份由 redirector 通过 PROXY v2 TLV `0xE0` 携带的短 TTL JWT 证明，网关本地验签后映射为 namespace + ServiceAccount，不依赖源 IP；本次原型直接验证了该链路（无任何 Pod IP 绑定逻辑）。SNAT 不影响鉴权。
3. **隧道和 iptables 透明转发不是 HTTP-only 的必需组件**：自定义隧道（外层 TLS + PROXY v2 + 原始字节流）唯一的用途是承载跨 netns 的“原始目的 + 身份”元数据；HTTP 层控制用**显式 HTTP 代理（CONNECT）**即可，不需要 iptables、redirector、PROXY v2 或 hostPort 隧道端口。只有目标客户端完全不认代理变量且必须强制透明拦截时，才考虑 Pod 内透明 sidecar；节点级 iptables + redirector 不进入 v1。原型里的隧道/重定向仅用于证明透明路径可行，不代表推荐形态。

4. **优先采用开源底座，自研范围收窄到策略与凭证经纪**：
   - **agentgateway（Apache-2.0，Rust）作为 HTTP-only 显式代理首选**：官方文档支持 HTTP CONNECT 出站代理、`tunnelProtocol: connect`、TLS 终止与 `tls.mode: dynamicCa`（按请求 hostname 动态签发叶证书）、`backendTLS` 重发 TLS、HTTP/2/gRPC、WebSocket 升级、external authorization（Envoy ext_authz gRPC 兼容 + HTTP）、backendAuth/token exchange/credential 注入。仍须 POC 验证 CONNECT 后 MITM + 凭证注入的完整链路与许可证/版本稳定性。
   - **Envoy 作为对照/备选**：已验证 `proxy_protocol` + TLV `0xE0`、`ext_proc`/`ext_authz`、SDS；forward-proxy CONNECT + 动态 MITM 证书不如 agentgateway 现成，适合作为同条件基准或透明监听备选。
   - **Squid `ssl_bump` / mitmproxy**：只用于快速透明/异常 TLS POC 对照；Squid `sslcrtd` 动态叶证书 + ICAP 可行但扩展性有限，mitmproxy 与 OpenSandbox egress sidecar 类似，仅脚本级。
   - **策略/凭证不要用 WASM/CEL 塞进代理进程**（与 ADR-0002“无进程内动态代码、凭证不进插件”冲突）；外部 extAuthz/策略适配器是更清晰的边界。
5. **自研最小原型可行**：用 Go 写的 mini-gateway（约 700 行核心代码）在隔离容器内完成 12 类场景、14 个断言，**全部通过**；包含重定向、`SO_ORIGINAL_DST`、`SO_MARK` 防回环、TLS 隧道、PROXY v2 + TLV `0xE0` ES256 JWT 本地验签、SNI 预检、MITM 动态叶证书、HTTP/1.1 + HTTP/2、deny-overrides 策略、凭证 overwrite/placeholder 注入、Host/SNI 目标绑定、路径穿越拒绝、metadata IP 阻断、SSE 流式转发、审计事件。
6. **落地建议**：**HTTP-only + 显式代理**。入口用 `HTTP_PROXY`/`HTTPS_PROXY`（HTTPS 走 CONNECT 后 MITM），**不需要 iptables / redirector / PROXY v2 / 自定义隧道**；数据面首选 **agentgateway（Apache-2.0）** 做 CONNECT + dynamicCa + backendTLS，策略与凭证注入通过外部 extAuthz/适配器或 agentgateway 策略实现；Envoy 作为对照与透明监听备选。高密度部署用 DaemonSet，HA 用多副本或双 DaemonSet/Service。Go 控制面不变；Rust 自研数据面降为备选。详见 §5。

## 2. 对 `方案.md` 的逐条核对

| 方案.md 论断 | 结论 | 依据 |
| --- | --- | --- |
| Deployment + Service 不能用 REDIRECT，需 CONNECT/SOCKS5/TPROXY | **部分错误**：无需 CONNECT/SOCKS5，也无需 TPROXY；Pod 内 redirector 读 `SO_ORIGINAL_DST` 后用 PROXY v2 隧道送到网关即可 | 原型 case 1~12，网关在 `127.0.0.1:15080`，客户端只做普通 HTTPS 请求，经 REDIRECT 透明接入 TLS |
| DaemonSet 可直接 iptables REDIRECT 到 hostPort 保留 `SO_ORIGINAL_DST` | **错误**：`SO_ORIGINAL_DST` 仅在同一 netns 有效，跨 Pod netns 读取不到原始目的 | Linux netfilter 语义；原型中 redirector 必须与被劫持连接同 netns（同一容器）才读到 `origDst` |
| Deployment + Service 经 SNAT 丢失真实源 Pod IP，鉴权受影响 | **不适用于本设计**：身份用 TLV `0xE0` 内的短 TTL JWT（`system:serviceaccount:ns:sa`）本地验签，不用源 IP | 原型 `identity_invalid` / `no_policy` / 正常放行均只依赖 JWT |
| DaemonSet 天然保留真实源 Pod IP，可用 Informer 缓存 Pod IP 匹配凭证 | **不推荐**：Pod IP 会复用、Informer 有延迟、Pod 生命周期短；用 JWT 更稳，且与 Deployment 模式统一 | 现有设计 01 §1.4；原型无 Pod IP 依赖 |
| Envoy `original_dst` + `ORIGINAL_DST` cluster 可承接沙箱 REDIRECT | **仅同 netns 可行**；跨 Pod 需先把原始目的封装进连接再交给 Envoy，Envoy 需要额外的外层终结器 | 原型环境验证：Envoy 15081 的 PROXY v2 + TLV 可读出；15082 的“TLS 内再 PROXY v2”被 reset |
| Envoy `ext_proc` 回调凭证服务，可直接拿 `downstream_remote_address` 做租户校验 | 可实现，但每请求多一跳 RPC；`downstream_remote_address` 仍是 PROXY v2/SNAT 后的地址，应使用 TLV 中的 JWT 身份，且需自建 ext_proc 服务 | Envoy 文档 + 本次 TLV 解析验证 |
| mitmproxy transparent 模式适合初期快速验证 | **适合验证**，不适合长期运行：Python 性能/内存、策略与凭证经纪需另写 addon、无 K8s 原生模型 | 与设计 03 的性能/有界目标对比 |
| agentgateway / Higress（Envoy 内核）作为集中式网关 | **事实修正**：agentgateway 是 Rust 数据面；Higress 基于 Envoy，扩展靠 WASM 插件 | 本轮检索与项目文档；与 ADR-0002 无 WASM 决策冲突 |
| 防回环 `-m owner --uid-owner`；防绕过 fail-closed（含 metadata、IPv6、DNS） | **正确**：原型用 UID + `SO_MARK` 双重 RETURN 防回环，并验证 metadata 地址在网关侧被 `destination_blocked` 拒绝 | 原型 e2e case 8；现有设计 05 §3 fail-closed 表 |
| CA 私钥只放网关，不能给沙箱 | **正确**：原型用同一容器目录模拟 PKI，未做文件系统隔离；生产应按设计 04/05 由网关内存持有 MITM 中间 CA 私钥、沙箱只信任 workload 根公钥 | 现有设计 04 §5/§8、05 T1/T6 |

## 3. 最小原型对比验证

### 3.1 参与对比的实现

| 实现 | 角色 | 验证内容 | 结论 |
| --- | --- | --- | --- |
| **mini-gateway（自研 Go 原型）** | 主验证对象 | 完整链路：iptables REDIRECT → redirector（`SO_ORIGINAL_DST` + `SO_MARK` + TLS 隧道 + PROXY v2/TLV `0xE0` JWT）→ 网关（本地 JWT 验签、SNI 预检、MITM、HTTP/1.1+HTTP/2、L7 策略、凭证注入、上游 TLS 严格校验、审计） | 14/14 断言通过；可实现、可控 |
| **Envoy 1.36.4**（`higress/gateway:2.1.9-envoy136` 内二进制） | 业界成熟代理边界测试 | listener filter 顺序、PROXY v2 + TLV `0xE0` 解析、PROXY-before-TLS 与 TLS-内-PROXY 的差异 | 1) PROXY v2 + TLV 0xE0 可解析并写入动态元数据/访问日志（`PROXYLOG identity=fake-jwt-token ...`）；2) PROXY v2 在 TLS 前 + 下游 TLS 可工作；3) **先 TLS 再把 PROXY v2 放内部被 reset**，无法直接套用现有“外层 TLS 内嵌 PROXY”设计 |
| mitmproxy | 备选快速验证工具 | 未运行（需另装 Python 包；透明模式依赖 netns 内 REDIRECT，与原型 redirector 类似） | 仅适合脚本级 POC；不进入生产选型 |

### 3.2 原型功能验证（14/14 通过）

环境：Alpine 3.20 容器，`--cap-add NET_ADMIN,NET_RAW`，其余进程同一 netns；上游 echo 与网关以非 root 用户 `gwuser` 运行（UID 绕过 REDIRECT），redirector 以 `SO_MARK=1` 拨网关（mark 绕过 REDIRECT）。客户端为容器内 curl，信任 workload root CA。

| # | 场景 | 结果 |
| --- | --- | --- |
| 1 | 允许的 `POST /v1`，客户端自带伪造 `Authorization: Bearer FAKE` | 上游收到 `Bearer REAL-OPENAI-TOKEN`，伪造值被剥离（overwrite） |
| 2 | `/health` allow 无凭证 | 200 转发，不带 `Authorization` |
| 3 | `DELETE /v1/echo` 未匹配 allow | 403 `default_deny` |
| 4 | host-level deny 的 `blocked.example.test` | TLS 预检阶段关闭连接（客户端 TLS 失败），不进入 HTTP |
| 5 | placeholder 凭证：匹配占位符 / 未匹配 | `aegress:api2` → `REAL-API2-KEY`；未带占位符则原样转发且不泄露真实值 |
| 6 | SNI 为 `api.example.test` 但 `Host: api2.example.test` | 403 `host_sni_mismatch` |
| 7 | 路径 `/v1/../v1/echo`（`--path-as-is`） | 400 `bad_path` |
| 8 | 目标 `169.254.169.254`（容器内给 loopback 加地址模拟可达） | 网关 `destination_blocked`，客户端 TLS 断开 |
| 9 | `curl --http2` 经 MITM | 协商到 `HTTP_VERSION=2`，凭证注入正常 |
| 10 | SSE 端点 `/v1/stream` | 逐块收到 5 个 `data:` 事件 |
| 11 | 过期 token、错误 `aud` token | 连接被拒（fail-closed） |
| 12 | 有效 token 但身份无策略（`team-b/other`） | 拒绝（`no_policy`，隧道/策略层均无放行） |

说明：原型还验证了 `SO_ORIGINAL_DST` 取值、PROXY v2 头长度与 TLV 边界检查、ES256 验签、叶证书按 SNI 动态签发与缓存、审计 JSON 事件（14 条）。

### 3.3 Envoy 边界测试记录

| 测试 | 配置 | 结果 |
| --- | --- | --- |
| 15081：PROXY v2 + TLV `0xE0` 直接进 TCP proxy | `envoy.filters.listener.proxy_protocol` 第一个 filter，`tlv_type: 0xE0` | 成功；访问日志输出 `identity=fake-jwt-token`，`src/dst` 取 PROXY 头中的 10.0.0.5:40000 → 10.0.0.9:443 |
| 15082：PROXY v2 后做下游 TLS（`DownstreamTlsContext`） | 先 `proxy_protocol` filter，再 filter chain TLS | 成功完成 TLS 并转发到 echo |
| 15082：先 TLS 握手，再在 TLS 内发 PROXY v2（现有 Aegress 隧道形态） | 仅 TLS transport socket，无外层 proxy_protocol | 连接被 reset（Envoy 把内部 PROXY 字节当作应用数据/或 TLS 不识别），**证明需要自研外层终结器** |

补充：Envoy 二进制来自现有镜像 `/usr/local/bin/envoy`（版本 1.36.4）；容器以 `--entrypoint /usr/local/bin/envoy` 启动，避免镜像默认的 pilot-agent 入口。

### 3.4 DaemonSet 拓扑与多副本 HA 验证

- **DaemonSet 跨 netns 拓扑**：在测试机 Docker bridge 网络上起两个容器模拟 Pod 与节点——`ds-pod`（独立 network namespace，仅含 redirector + iptables REDIRECT 443→127.0.0.1:15001）与 `ds-node`（网关监听 0.0.0.0:15080、上游 echo 监听 0.0.0.0:443）。`ds-pod` 中 curl 目标解析到 `ds-node` IP（172.18.0.2），经本地 REDIRECT 后 redirector 读取客户端原始 `SO_ORIGINAL_DST` 并通过 TLS 隧道拨 `ds-node:15080`，PROXY v2 携带原始目的 + 身份 JWT。结果：允许的 POST 返回 `Bearer REAL-OPENAI-TOKEN`；DELETE 返回 403 `default_deny`；`ds-node` 审计出现 `http_request`（`orig_dst=172.18.0.2:443`、`subject=system:serviceaccount:team-a:research-agent`、`rule=allow-api`）。验证说明：`e2e/run-daemonset-e2e.sh` 提供同类拓扑脚本（宿主机侧用上述双容器手工验证；脚本内嵌套 docker 路径在本测试机受限，Phase 1 在 kind/k3s 中重跑）。
- **双实例主备 failover**：同一容器内启动两个网关（15080 主、15081 备），redirector 配置 `--gateway-addr 127.0.0.1:15080,127.0.0.1:15081`。结果 5/5 通过：主存活时请求走主；杀掉主进程后新连接自动落到备（备审计日志出现 `http_request`）；主恢复后新连接回到主；两实例都停止时客户端连接失败（fail-closed，无直连旁路）。验证脚本 `e2e/run-ha-e2e.sh`。
- 说明：跨容器跨 netns 的 `run-daemonset-e2e.sh` 在测试机嵌套 Docker（容器内 docker-cli）未完成全部执行，已改在宿主机侧用同 netns 容器验证核心链路（客户端 netns 与实际 Pod netns 同为独立 network namespace，效果等价）；k3s 端到端留待 Phase 1。
- 示意清单 `deploy/daemonset-ha.yaml` 给出双 DaemonSet（`aegress-gateway-a` 15080 / `aegress-gateway-b` 15081，`maxUnavailable: 0`）与 demo policy ConfigMap，仅作拓扑说明，未在 k3s 应用。

### 3.4 性能基线（仅作相对参考）

测试条件：同一容器 loopback，Python 标准库客户端，HTTP/1.1 keep-alive，`/health`（无凭证注入，仅 TLS + 策略 + 上游转发），预热 1 次后计时。数据量小、带有 Python 客户端开销，绝对值不代表生产。

| 场景 | 直接上游 p50 / p99 | 经 mini-gateway p50 / p99 | 吞吐对比 |
| --- | --- | --- | --- |
| 并发 1，每连接 50 请求 | 0.24 ms / 41.13 ms | 0.47 ms / 41.36 ms | 881 → 708 req/s |
| 并发 8，每连接 100 请求 | 1.30 ms / 40.20 ms | 1.60 ms / 41.23 ms | 3994 → 3489 req/s |

- 额外 p50 延迟约 **0.23~0.30 ms**（本机 loopback，含 MITM TLS 终止）。
- 进程 RSS：网关约 7.4 MB、redirector 约 6.9 MB（Go 1.27 单静态二进制 11.4 MB）。
- 隧道本身不带来吞吐或延迟收益；这里的额外开销主要来自 TLS MITM、策略匹配与上游连接，隧道封装只是 O(字节) 转发。后续用 Envoy+ext_proc 与显式 CONNECT 路径做同条件对比，确认代理底座本身的延迟/内存。

## 4. 资源占用与清理

- 所有验证在 Ubuntu 测试机的 Docker 容器/临时网络内完成：容器 `aegress-poc-e2e`、`aegress-bench`、`env-echo`、`env-envoy` 均为 `--rm`/已 `docker rm -f`；临时网络 `aegress-poc`、`aegress-eval` 已删除；`/tmp/aegress-poc` 已清理。
- **k3s 未被占用**：本次没有在 k3s 创建 namespace、Pod、Service、ConfigMap 或镜像；已用 `kubectl get ... -A` 复核无 `aegress` 相关资源。仓库根目录 `logs/` 是 ssh-mcp 的本地日志（当前被服务进程占用，未纳入提交）。

## 5. 落地选型与后续路线

### 5.1 架构基座（建议）

**HTTP-only 范围下的简化结论（最新）**：控制面只做 HTTP 层（HTTP/HTTPS、WebSocket、gRPC），默认入口是**显式 HTTP 代理（`HTTP_PROXY`/`HTTPS_PROXY`，HTTPS 走 CONNECT 隧道后做 TLS 终止）**，不需要 iptables、redirector、PROXY v2、自定义隧道或 hostPort 15080/15081。节点级 iptables 转发只在“客户端完全不认代理变量且必须强制透明拦截”时作为可选适配器，v1 不做。显式代理下 HTTPS/WS/gRPC 的覆盖方式：HTTPS = CONNECT 后 MITM 终止并按 Host/Path/Method 做 L7 策略与凭证注入后重新发起 TLS；WebSocket = HTTP Upgrade 或 CONNECT 后 HTTP/1.1；gRPC = HTTP/2（CONNECT 后 TLS/ALPN h2），需要 HTTP/2 端到端转发。身份可放在 `Proxy-Authorization` 的 JWT，不依赖源 IP。

| 层 | 选择 | 理由 |
| --- | --- | --- |
| 接入与拦截 | **显式 HTTP 代理（`HTTP_PROXY`/`HTTPS_PROXY`，CONNECT）为默认**；仅当目标客户端不认代理变量时，才使用 **Pod 内透明 sidecar**（iptables REDIRECT 到本 Pod 代理）。节点级 iptables + redirector 不作为默认 | HTTP 层控制只需要代理协议；显式入口免去 netns 原始目的、隧道、redirector；Pod 内 sidecar 是最薄兜底 |
| 网关形态 | **DaemonSet（node-local，hostPort 代理端口）或 Deployment + Service**；高密度用 DaemonSet，HA 用多副本或双 DaemonSet | 节点级复用叶证书缓存/连接池/策略快照；显式代理可通过 Service/LB 直接分发，不再需要 hostPort 15080/15081 的隧道端口与 redirector failover |
| 前端适配器 | **无自定义隧道**；默认由代理直接接收 HTTP 请求与 CONNECT 隧道；MITM 在 CONNECT 后按 SNI/Host 动态签发叶证书 | 隧道不提升性能；HTTP-only 下不需要 PROXY v2/TLV 承载原始目的；身份放 `Proxy-Authorization` 或代理连接元数据 |
| 数据面 | **agentgateway（Apache-2.0，Rust 代理）为首选底座 + 外部 extAuthz/策略适配器**；备选：Envoy（静态/透明监听、ext_proc）；Go mini-gateway 作为协议对拍 oracle | agentgateway 已支持显式 CONNECT 出站代理、`dynamicCa` 动态签发叶证书、`backendTLS` 重发 TLS、HTTP/2、gRPC、WebSocket 升级、external authorization 与 credential/transformation 策略，贴合 HTTP-only 需求；Envoy 在 forward-proxy + CONNECT MITM 上需更多自拼；两者都需 POC 验证 |
| 控制面 | Go（CRD、Webhook、CA、快照推送）；凭证刷新单写者 | 与现有 ADR/设计 04 一致，不变 |
| 参考/对照 | agentgateway（首选底座/显式代理）、Envoy（对照/透明监听备选）、Squid/mitmproxy（透明 POC 对照）、Go mini-gateway（协议对拍 oracle） | Go 原型保留为可执行规格与 CI 回归基线 |

关于“是否自研数据面”：**默认不自研代理**。先做 agentgateway 显式 CONNECT + dynamicCa + 外部策略/凭证适配器的 POC，覆盖 HTTPS、WebSocket、gRPC；不足部分再用 Envoy 或薄适配器补齐。ADR-0001 的 Rust 自研方案降为 Envoy/agentgateway 无法覆盖时的备选。显式代理模式下 HA 由 Service/LB 或代理地址列表承担，不需要 redirector failover；下面双 DaemonSet/redirector 内容仅适用于可选透明模式。

**DaemonSet 模式下的多副本高可用**：

- 单节点一个 DaemonSet 是单点：节点上 gateway Pod 重启/失效期间，该节点所有沙箱新连接都会失败（fail-closed）。高密度节点应有节点内冗余：
  1. **双 DaemonSet（推荐，v1 最简单）**：`aegress-gateway-a`（hostPort 15080）与 `aegress-gateway-b`（hostPort 15081），两个 Pod 反亲和/独立 PDB；redirector 的 `AEGRESS_GATEWAY_ADDR` 为逗号分隔列表 `<nodeIP>:15080,<nodeIP>:15081`，建连失败时按顺序 failover。两个实例从控制面订阅同一快照，无共享状态；滚动升级时先更新 a 再更新 b，redirector 自动切换到存活的实例。
  2. **可选增强**：redirector 对每个 endpoint 做轻量健康探测/熔断（失败后短时间摘除），避免每次连接都等待超时；连接失败只影响当前 TCP 连接，客户端重试可落到另一个实例。
  3. **跨节点兜底**：节点级 gateway 全挂时，不应回退直连；由 Cilium CNP 阻断旁路，客户端按 fail-closed 收到连接失败，平台重建 Pod/节点后恢复。需要更低恢复时间时，可把主 DaemonSet 与一个 Deployment+Service 备选网关同时分发地址（`gateway-a:15080,gateway-b:15081,service:15080`）。
- **多副本一致性**：gateway 无状态，仅依赖快照版本；两个 DaemonSet 由同一控制面 leader 推送相同快照，策略/凭证/证书缓存各自独立、可按节点容量横向扩容（每节点 2 实例 × 节点数）。滚动升级采用 `maxUnavailable: 0`（先起新 pod 再删旧 pod）配合双 DaemonSet 端口隔离，避免端口冲突。
- **成本**：每节点两个 gateway 进程；具体 RSS 需按 Envoy+ext_proc 与 Go/Rust 实现实测（Go 原型单进程约 7 MB；Envoy 基准内存另计）。若节点资源极紧可只在关键节点启用第二副本。

**为什么 DaemonSet 适合高密度沙箱**：

- **节点级共享**：叶证书缓存、上游连接池、快照与策略编译结果、审计缓冲在每节点只一份，不随沙箱数量线性增长；Service 模式下多副本同样共享，但每连接多一次跨节点负载均衡跳数且故障域更大。
- **零跨节点延迟与流量**：本机代理（redirector 到本机 `hostPort`，或同 netns sidecar）不出节点，适合大量短生命周期沙箱的并发握手与长连接 SSE。
- **故障隔离**：单节点网关故障只影响本节点新连接；Service 模式副本故障会由负载均衡重分配到其他节点，但也会把其他节点拖入故障域。
- **透明模式的定位**：DaemonSet + hostPort 不能接收 Pod netns 中 REDIRECT 后的连接（`SO_ORIGINAL_DST` 不跨 netns）；若选择“透明拦截 + 节点网关”组合，Pod 内 redirector 是必需的。若采用显式 CONNECT/SOCKS5 或同 netns sidecar，则不需要 redirector。
- **高密度约束**：每节点连接数/文件描述符/`net.core.somaxconn`、redirector 每 Pod 的并发上限（设计 03 §8）需按节点容量统一预算；hostPort 在 Cilium `kubeProxyReplacement=true` 下的 CNP 匹配需按设计 04 §9.5 验证。
- **HA 配置要点**：`PodDisruptionBudget` 需按 DaemonSet 维度配置（或使用双 DaemonSet 各 1 副本，确保驱逐 a 时 b 仍在）；节点维护时先 drain 前确认另一个端口实例就绪；redirector 的 failover 列表来自 Webhook 注入的 `aegress-gateway-addr` 注解（由 Helm 按部署形态生成）。

### 5.2 后续落地路线

1. **Phase 0.5（本次已交付）**：原型可执行规格 + 14 项 e2e 用例 + Envoy 边界对比记录；将 `e2e/run-e2e.sh` 接入 CI（Docker-in-Docker 或 privileged runner）。
2. **Phase 1（MVP，建议 3~4 周）**：
   - 控制面 Go：`EgressPolicy` / `CredentialProvider` / `CredentialSet` / `CredentialRuleSet` CRD、Webhook 注入 redirector+init、CA/证书、快照编译与 gRPC 推送（先单副本+本地文件/内存快照即可）。
   - 数据面：先做 **agentgateway 显式 CONNECT + dynamicCa + 外部策略/凭证适配器** 最小 POC，覆盖 HTTPS（MITM）、WebSocket（Upgrade）、gRPC（HTTP/2）；用本次 e2e 场景作为行为验收。Envoy 作为对照，Pod 内透明 sidecar 作为客户端不认代理变量时的兜底。
   - K8s 端到端：优先在 kind/k3s 上验证 **显式代理（DaemonSet 或 Service）+ `HTTP_PROXY`/`HTTPS_PROXY` 注入** 拓扑；记录 Pod 启动耗时、并发连接、Cilium CNP 兼容性；验证多副本 HA 与滚动升级。透明 redirector 模式仅在客户端不认代理变量时再验证。
3. **Phase 1.5（加固与边界测试）**：
   - 引入业界对照边界用例：Envoy（PROXY/TLV/original_dst 行为对照）、agentgateway（token exchange/DPoP/MCP 语义对照）、mitmproxy（异常 TLS 脚本对照）；覆盖 QUIC/UDP443、IPv6、metadata、直连 IP、SNI/Host 伪造、DNS 重绑定、chunked 走私、401 刷新重放、SSE/HTTP2、慢连接/大 header。
   - 压测与长稳：Envoy+ext_proc、Go 原型与（若需要）Rust 适配器的 RSS/CPU/p99/连接数/证书缓存命中对比，补齐设计 03 §12 目标。
4. **Phase 2**：凭证经纪扩展（OAuth2 client credentials、refresh token 单写者、DPoP/mTLS 发送方约束、WAG 实验）、多租户分片与审计、大规模快照增量推送。

### 5.3 需要确认/规避的点

- **不要**把网关做成 hostNetwork + 直接改节点 iptables；网关仍以普通 Pod（hostPort 即可）运行并由 Cilium CNP 保护，Pod 间隔离与策略按设计 04/05。
- **隧道定位**：自定义隧道只作为跨 netns 透明模式的可选适配器，不作为默认入口或性能路径；默认采用显式 CONNECT/SOCKS5 或同 netns sidecar。若保留跨 netns 隧道，不要在 Envoy listener 上直接解析 TLS 内层 PROXY（本次实测会被 reset），应由独立的薄终结器解析后再交给 Envoy/代理。
- **不要**在 v1 引入 WASM/CEL 插件承载凭证逻辑（与 ADR-0002 冲突，且凭证会进入插件内存）。
