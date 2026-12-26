# 设计 04：Go 控制面、gRPC 快照推送与 Cilium 集成

> 状态：Draft for review。相关：[总体架构](00-overview.md)、[身份与凭证](01-identity-and-credentials.md)、[L7 策略模型](02-policy-model.md)、[Rust 数据面](03-data-plane.md)、[安全/可靠性/路线图](05-security-reliability-roadmap.md)、[ADR-0001](../adr/0001-go-control-plane-rust-data-plane.md)。

## 1. 职责与原则

控制面是 **Go 编写的 Kubernetes 原生控制器**（`aegress-controller`），只做控制路径工作，不转发任何业务流量，也不保存数据面私钥（gateway 的 serving 私钥、MITM 中间 CA 私钥都在 Rust gateway 进程内生成且不离开进程）。

控制面职责：

1. **Admission Webhook**：对声明 `aegress.io/inject` 的 Pod 注入 native sidecar redirector、init container、CA bundle、projected identity token 卷与拦截配置；
2. **CRD 控制器与编译校验**：watch `EgressPolicy` / `CredentialProvider` / `CredentialSet` / `CredentialRuleSet` / `IdentityProvider` / `AegressGateway`，做引用、冲突、可达性校验，写 status conditions / events；
3. **CA 与注册**：管理 Control Root CA 与 Workload Root CA，接受 gateway 的 `Enroll`/`Renew`（CSR 签发服务证书与每 gateway 专属 MITM 中间 CA 证书），维护 gateway 注册表；
4. **身份元数据发现**：拉取 Kubernetes OIDC / SPIFFE / 企业 OIDC 的 issuer、JWKS 并编入快照，数据面不直接访问 API Server/IdP 发现端点；
5. **快照编译与 gRPC watch 推送**：leader 作为唯一写者把策略/JWKS/凭证配置/证书编译成版本化不可变 Snapshot，通过 **mTLS gRPC 双向流** 流式推送给订阅的数据面，处理 ACK/NACK、心跳、租约续期与证书续签；
6. **可选 Refresh-token 生命周期管理**：对 `oauth2RefreshToken` 类型的 SSO 预注册刷新令牌，由 leader 单写者刷新并乐观锁回写 Secret，只把当前 access token 推入快照。

原则：

- **Leader 单写者**：所有会修改状态或分配版本号/刷新令牌的循环只在 leader 上运行；其他副本热备并服务无状态 Webhook。
- **数据面零 Kubernetes API 依赖**：Rust gateway 与 sidecar/init 不链接 client-go、不需要 Kubernetes RBAC；只通过 gRPC watch 接收快照与证书。
- **失效即拒绝（fail-closed）**：引用无效/编译失败不产生部分生效策略；快照无法编译/认证/应用时保持旧快照并上报；快照过期后数据面拒绝新请求。
- **无动态执行**：控制面不向数据面下发 Wasm/Lua/脚本；CRD 字段经 protobuf 序列化为封闭类型化数据，由 Rust 原生匹配器解释。
- **最小暴露面**：控制面不暴露公网；Webhook 与 gRPC 使用由 Control CA 签发的证书；Secret 读取范围可收紧（见 §8 与待确认项）。

## 2. 组件与进程结构

```mermaid
flowchart TB
  subgraph K8s["Kubernetes API / etcd"]
    CRD["CRDs: EgressPolicy / CredentialProvider /<br/>CredentialSet / CredentialRuleSet /<br/>IdentityProvider / AegressGateway"]
    SEC["Secrets (aegress.io/credential=true)"]
    WHCFG["MutatingWebhookConfiguration"]
  end

  subgraph CP["aegress-controller (Go Deployment, replicas ≥ 2)"]
    WH["Admission Webhook /mutate :10443<br/>(所有副本; informer cache)"]
    LEAD["Leader 组件 (leader-only)<br/>Controllers · Snapshot Compiler<br/>CA Manager · Enrollment/Renew<br/>Refresh Lifecycle Manager"]
    GRPC["Snapshot gRPC :10444 (mTLS)<br/>WatchSnapshots / Enroll / Renew"]
    MET["metrics :9090"]
    PROF["pprof/runtime :6060<br/>(可选，默认关闭)"]
  end

  subgraph DP["Data plane (Rust, 不访问 K8s API)"]
    GW["aegress-gateway<br/>DaemonSet (node) 或 Deployment+Service"]
    SB["沙箱 Pod: aegress-init + redirector"]
  end

  IDP["K8s OIDC / SPIFFE / 企业 OIDC (JWKS)"]
  APISRV["kube-apiserver"]

  CRD --> LEAD
  SEC --> LEAD
  LEAD --> WHCFG
  LEAD -->|"gRPC 流式推送快照 / LeaseRenewal"| GRPC
  GRPC <-->|"mTLS gRPC watch (双向流)"| GW
  GW -->|"TLS 服务端认证 + PROXY v2 + TLV 0xE0 JWT"| SB
  WH <-->|"AdmissionReview"| APISRV
  LEAD -->|"OIDC discovery / JWKS"| IDP
  WH -.->|"informer: Pod 创建时读取策略"| K8s
```

### 2.1 运行形态

- 单个 Go 二进制 `aegress-controller`，通过 subcommand/flag 启动 `controller`（默认，包含全部上述角色）与 `aegressctl` 分离（CLI 只读诊断）。
- Deployment 放在 `aegress-system` namespace，`replicas: 2`（或更多），`leaderElection: true`，Lease 名 `aegress-controller-leader`（`leaseDuration 15s / renewDeadline 10s / retryPeriod 2s`）。
- **Webhook** 监听 `:10443`，在**所有副本**服务（无状态，读 informer 缓存与 CA 公共材料）；Service `aegress-webhook`（443 → 10443）选择所有 controller Pod。
- **Snapshot gRPC（`WatchSnapshots`、`Enroll`、`Renew`）** 监听 `:10444`，逻辑上只在 **leader** 服务。为了让 gateway 只拨一个稳定 Service 地址，采用 **leader 标记 + 专用 Service**：
  - controller 获得/释放 leader 时 patch 自身 Pod 的 label `aegress.io/snapshot-leader: "true"`（仅 namespace 内 Pod patch 权限）；
  - Service `aegress-controller`（10444 → 10444）的 selector 为 `aegress.io/snapshot-leader: "true"`，所以 EndpointSlice 只指向当前 leader；
  - 非 leader 的 gRPC handler 直接返回 `UNAVAILABLE`（携带 retry 建议），正常情况下 gateway 不会命中；
  - leader 切换窗口内 gateway 会短暂重连失败，但数据面在快照 `valid_until` 内继续服务（见 §6.4）。
  - 备选方案（待确认）：所有副本都接受 `WatchSnapshots` 并在非 leader 时把双向消息代理到 leader；或所有副本共享快照存储。v1 采用 leader 专用 Service，实现最简单、版本单调性最强。
- **Metrics** `:9090`（可选 Service 供 Prometheus 抓取）；`/healthz`（进程存活）、`/readyz`（informer cache 同步完成、CA 材料可用、webhook 就绪；leader 额外要求 snapshot 管线就绪）。
- **性能剖析（可选，默认关闭）**：独立监听 `:6060`（`--pprof-addr`，仅集群内；见 §10.3），提供 Go `net/http/pprof`（CPU/heap/goroutine/block/mutex/trace）与 `runtime/metrics` 导出，并可选启用 Pyroscope push（`grafana/pyroscope-go`）。`/debug/pprof/*` 不挂在 Webhook `:10443`、gRPC `:10444` 或 metrics `:9090` 上。
- Webhook 需要 TLS 证书（Control CA 签发，SAN `aegress-webhook.aegress-system.svc`）；leader 在 CA 就绪/轮换后用乐观锁更新 `MutatingWebhookConfiguration.caBundle` 为当前 Control CA 公钥，非 leader 副本只读校验不写入。

### 2.2 Informer / Watch 模型与凭据读取

- 使用 controller-runtime（或 client-go）informer cache watch 上述 CRD、相关 Secret、ConfigMap 与 Pod（Pod watch 仅用于 webhook 所需的少量查询，可改为 API 直接读但缓存更稳）。
- Secret 读取：
  - 仅消费带 `aegress.io/credential=true` 标签的 Secret（informer 配置 label selector，减少缓存与事件量）；
  - `--watch-namespaces`（可选）限制 controller 观察的 namespace（平台托管时推荐）；为空表示集群范围（默认便于开箱即用，但需在安全文档中标注 Secret 读取权限范围）；
  - Secret 变化触发引用它的 `CredentialProvider` 重新校验，并触发快照重编译。
- controller 不修改用户 CRD spec；只通过 status conditions / events 报告状态。
- 变更去抖：CRD/Secret 事件 → 200ms debounce → 若 leader 则重编译；编译是纯函数（输入 CRD 快照 + Secret 值 + 元数据 + 版本号），便于单测与 fuzz。

## 3. CRD 清单与状态模型

API group/version：`aegress.io/v1alpha1`（草案，实现前可微调）。策略/凭证 CRD 字段详见设计 01、02。

| Kind | 作用域 | 作用 | 写入方 |
| --- | --- | --- | --- |
| `EgressPolicy` | Namespaced | 选择 ServiceAccount；拦截配置；L7 allow/deny/passthrough 规则；引用 `CredentialRuleSet` | 平台/租户运维 |
| `CredentialProvider` | Namespaced | 凭证来源（staticSecret / oauth2ClientCredentials / oauth2TokenExchange / jwtBearer / oauth2RefreshToken / workloadAuthorizationGrant），可选 `senderConstraint` | 平台/租户运维 |
| `CredentialSet` | Namespaced | 一组凭证的注入绑定（header、prefix、overwrite/placeholder） | 平台/租户运维 |
| `CredentialRuleSet` | Namespaced | 可复用的凭证匹配规则集（精确 host + scheme + pathPrefix + methods → CredentialSet） | 平台/租户运维 |
| `IdentityProvider` | Cluster | 域内身份 issuer / JWKS / audience / subject 映射（Kubernetes OIDC / SPIFFE / OIDC） | 平台运维 |
| `AegressGateway` | Cluster | gateway 注册表：instance_id、instance 元数据、证书链与有效期、最近心跳、已应用版本（controller 写入） | controller（leader） |

### 3.1 `IdentityProvider` 草案

```yaml
apiVersion: aegress.io/v1alpha1
kind: IdentityProvider
metadata:
  name: kubernetes-default
spec:
  type: kubernetes                  # kubernetes | spiffe | oidc
  issuer: https://kubernetes.default.svc
  jwksURL: https://kubernetes.default.svc/openid/v1/jwks
  audiences: ["aegress"]            # token 必须包含其中之一；可配多个
  subjectMapping:
    type: kubernetesServiceAccount  # 映射为 namespace + serviceAccount
  refreshInterval: 10m
  # 可选：caConfigMapRef 用于内部 JWKS 端点自定义 CA
```

- Helm 根据 `identity.*` values 自动创建/更新默认 `kubernetes-default` 提供器；如启用 SPIFFE/企业 OIDC，由平台运维额外创建。
- 控制器校验：`issuer` 为 https URL（允许集群内 http 仅显式开关）、`jwksURL` 合法、`audiences` 非空；JWKS 拉取失败时保留上次有效 JWKS 并在 status 报告 `JWKSStale`（超过最大陈旧时间则把相关身份验签从快照移除 → 请求 fail-closed）。

### 3.2 Status 与编译状态

- 所有用户 CRD 均有 `status.conditions`：`Ready`、`Invalid`（或 `Stale`），带 `reason`、`message`、`observedGeneration`。
- 规则集/凭证集/Provider 校验失败时标 `Invalid` 并记录 event；引用它的 `EgressPolicy` 也标 `Invalid`（不部分生效，见设计 02 §6）。
- 策略被排除后，其选择的服务账号在数据面表现为“无策略 → 默认拒绝”（`no_policy`），不会回退为放行。
- `AegressGateway` 供运维与 `aegressctl` 查看已注册 gateway、证书 `notAfter`、最近心跳、当前快照版本；删除该对象等价于吊销该 gateway 证书（mTLS 校验时 registry 不存在 → 拒绝）。

## 4. Admission Webhook 注入

### 4.1 Webhook 配置

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: aegress-injector
webhooks:
  - name: injector.aegress.io
    admissionReviewVersions: ["v1"]
    sideEffects: None
    failurePolicy: Fail
    matchPolicy: Equivalent
    reinvocationPolicy: Never
    timeoutSeconds: 5
    namespaceSelector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: NotIn
          values: ["kube-system", "kube-public", "kube-node-lease", "aegress-system"]
        - key: aegress.io/injection
          operator: NotIn
          values: ["disabled"]
    rules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
        scope: Namespaced
    clientConfig:
      service:
        namespace: aegress-system
        name: aegress-webhook
        path: /mutate
        port: 443
      caBundle: <Control CA PEM>    # controller 自动 patch
```

说明：

- `objectSelector` 只能匹配 label，无法表达 annotation 触发，因此不设 `objectSelector`，由 webhook handler 根据 handler 内规则判断是否注入（并处理非匹配 Pod 的快速通过）。
- `failurePolicy: Fail`：opt-in 的沙箱 Pod 在 controller 不可用时被挡住，保证不会在无保护状态下启动；系统 namespace 通过 `namespaceSelector` 与 `aegress.io/injection: disabled` 排除，避免影响集群启动与运维工作负载。
- `sideEffects: None`：webhook 只返回 JSONPatch，不修改集群状态；所有读取来自本地 informer cache。
- `reinvocationPolicy: Never`：注入只做一次；若集群中其他 webhook 在之后修改 Pod spec，可能覆盖我们的注入（文档建议把 Aegress webhook 放在其他 mutating webhook 之后；或通过 `reinvocationPolicy: IfNeeded` 做幂等复查——见待确认项）。

### 4.2 触发与排除规则（handler 内）

| 条件 | 行为 |
| --- | --- |
| `aegress.io/inject` 在 label 或 annotation 中为 `"true"`（两者都可，`"false"` 优先 opt-out） | 进入注入流程 |
| `aegress.io/inject` 为 `"false"`（label 或 annotation 任一） | 跳过注入（显式 opt-out 优先） |
| 未声明 `aegress.io/inject`，或值非法 | 跳过注入（不报错） |
| 已有 `aegress.io/injected: "true"` label/annotation，或已存在同名注入容器/卷 | 跳过（幂等） |
| `spec.hostNetwork: true` | opt-in 时**拒绝准入**（400，hostNetwork 会让 Pod netns 与节点共享，iptables 规则风险不可控） |
| `spec.os.name: windows` | opt-in 时**拒绝准入**（Aegress v1 仅支持 Linux） |
| Pod 所在 namespace 在排除列表或带 `aegress.io/injection: disabled` | 跳过（由 namespaceSelector 先过滤） |
| 控制器无法读取当前 Workload CA / 必要配置 | opt-in 时**拒绝准入**（fail-closed） |

### 4.3 注入内容（native sidecar 默认）

假设 namespace `team-a`、Pod `sandbox-0`、ServiceAccount `research-agent`，集群默认 mode 为 `service`：

**Labels / Annotations（注入后）**

```yaml
metadata:
  labels:
    aegress.io/injected: "true"                 # 供 Cilium CNP endpointSelector 使用
  annotations:
    aegress.io/injected: "true"
    aegress.io/gateway-mode: service            # node | service
    aegress.io/gateway-addr: aegress-gateway.aegress-system.svc:15080
    aegress.io/gateway-server-name: aegress-gateway.aegress-system.svc
    aegress.io/interception-digest: "sha256:..." # 拦截配置指纹，用于诊断存量 Pod 是否过期
    aegress.io/injection-revision: "1"           # 注入模板版本
```

**Init containers**

```yaml
initContainers:
  # native sidecar（K8s ≥1.29）：必须放在 initContainers 最前，先于普通 init container 启动
  - name: aegress-redirector
    image: <registry>/aegress-redirector:<version>
    restartPolicy: Always
    env:
      - name: AEGRESS_LISTEN
        value: "127.0.0.1:15001"
      - name: AEGRESS_GATEWAY_SERVER_NAME
        value: "aegress-gateway.aegress-system.svc"
      - name: AEGRESS_TLS_CA_FILE
        value: "/etc/aegress/control/ca.crt"
      - name: AEGRESS_IDENTITY_TOKEN_FILE
        value: "/var/run/secrets/aegress/token"
      - name: AEGRESS_MARK
        value: "1"
      # mode=node 时额外注入：
      - name: AEGRESS_NODE_IP
        valueFrom: {fieldRef: {fieldPath: status.hostIP}}
      - name: AEGRESS_GATEWAY_ADDR
        value: "$(AEGRESS_NODE_IP):15080"
      # mode=service 时：
      # - name: AEGRESS_GATEWAY_ADDR
      #   value: "aegress-gateway.aegress-system.svc:15080"
    volumeMounts:
      - {name: aegress-identity, mountPath: /var/run/secrets/aegress, readOnly: true}
      - {name: aegress-control-ca, mountPath: /etc/aegress/control, readOnly: true}
    securityContext:
      runAsNonRoot: true
      runAsUser: 15001
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities: {drop: ["ALL"], add: ["NET_ADMIN"]}   # SO_MARK；实测可去掉则去掉
      seccompProfile: {type: RuntimeDefault}
    resources:
      requests: {cpu: "10m", memory: "24Mi"}
      limits: {cpu: "200m", memory: "128Mi"}

  # 普通 init container，紧随 redirector 之后、用户 init container 之前
  - name: aegress-init
    image: <registry>/aegress-init:<version>
    env:
      - name: AEGRESS_INIT_CONFIG_B64
        value: "<base64(JSON InterceptionConfig)>"
      - name: AEGRESS_WORKLOAD_CA_PEM_B64
        value: "<base64(Workload Root CA PEM)>"
      - name: AEGRESS_CA_OUT_DIR
        value: "/var/run/aegress/ca"
      - name: AEGRESS_SIDECAR_MODE
        value: "native"
    volumeMounts:
      - {name: aegress-ca, mountPath: /var/run/aegress/ca}
    securityContext:
      runAsUser: 0
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities: {drop: ["ALL"], add: ["NET_ADMIN"]}
      seccompProfile: {type: RuntimeDefault}
    resources:
      requests: {cpu: "10m", memory: "16Mi"}
      limits: {cpu: "200m", memory: "64Mi"}
```

**普通 containers（应用容器与 sidecar）**

- 为每个非 `aegress-*` 容器追加只读卷挂载 `aegress-ca` → `/var/run/aegress/ca`；
- 设置（覆盖）以下环境变量为 `/var/run/aegress/ca/ca-certificates.crt`：
  `SSL_CERT_FILE`、`REQUESTS_CA_BUNDLE`、`CURL_CA_BUNDLE`、`NODE_EXTRA_CA_CERTS`、`GIT_SSL_CAINFO`、`AWS_CA_BUNDLE`、`PIP_CERT`、`CONDA_SSL_CAINFO`、`DENO_CERT`。
- 说明：Java（`cacerts`）、.NET 部分场景、自定义 TLS 库不会自动读取这些变量，需要镜像/启动脚本信任 `/var/run/aegress/ca/ca-certificates.crt`；文档在接入指南中提供示例。已有同名环境变量会被覆盖为合并后的 bundle（含系统根 + Workload Root CA）；需要额外自定义 CA 时通过 `aegress-workload-ca` Helm 值追加到 Workload CA bundle，或 bakes 进镜像。

**Volumes**

```yaml
volumes:
  - name: aegress-identity
    projected:
      sources:
        - serviceAccountToken:
            audience: aegress              # Helm identity.audience
            expirationSeconds: 1800        # Helm identity.expirationSeconds（K8s 下限 600）
            path: token
  - name: aegress-control-ca
    configMap:
      name: aegress-trust                  # 只含 Control CA 公钥（ca.crt）
  - name: aegress-ca
    emptyDir: {}                           # init 写入，应用容器只读挂载
```

> `aegress-identity` 卷**只挂载到 redirector 容器**；应用容器没有该卷的挂载点。

### 4.4 拦截配置与网关地址计算

1. **拦截配置**（`InterceptionConfig`）：
   - 选择 namespace 内对 Pod 的 ServiceAccount 生效、且 `enforcement == enforce`、状态有效的 `EgressPolicy`；
   - 取配置了 `spec.interception` 的最高 `priority` 者（同 priority 按名称字典序最小）；都没有则用 Helm 默认 `{mode: external, ports: [80,443]}`；
   - 合并 Helm 全局 `clusterCIDRs` 到 `excludeCIDRs`；
   - 计算 `{mode, includeCIDRs, excludeCIDRs, ports, redirectPort: 15001, mark: 1, waitForRedirector: true}`，base64 JSON 写入 `AEGRESS_INIT_CONFIG_B64`；任何非法（空 ports、mode=cidrs 且 cidrs 为空）在 webhook 侧报错并拒绝注入（fail-closed）。
   - 摘要写入 `aegress.io/interception-digest`；`aegressctl` 可按该值对比当前期望配置并列出需要重建的 Pod。
   - 没有任何有效 enforce 策略选中该 SA 时，仍按默认拦截配置注入：Pod 所有出站被送到 gateway，由 gateway 以 `no_policy` 拒绝（保证后续新增策略无需重建 Pod，且不会绕过）。
2. **网关地址**：
   - mode 来源优先级：Pod annotation `aegress.io/gateway-mode` > Helm `gateway.defaultMode`（`service` 或 `node`）；
   - `node`：`AEGRESS_GATEWAY_ADDR=$(AEGRESS_NODE_IP):15080`（Downward API `status.hostIP`）；
   - `service`：`AEGRESS_GATEWAY_ADDR=aegress-gateway.<ns>.svc:15080`（若配置了 clusterDomain 可带 `.cluster.local`；ServerName 保持 `aegress-gateway.<ns>.svc`）；
   - `AEGRESS_GATEWAY_SERVER_NAME` 在两种模式下相同：`aegress-gateway.<ns>.svc`（gateway 服务证书 SAN 覆盖 `aegress-gateway`、`aegress-gateway.<ns>`、`aegress-gateway.<ns>.svc`、`aegress-gateway.<ns>.svc.<clusterDomain>`）。
3. **Classic sidecar 模式**（`sidecarMode: classic`，用于 K8s <1.29 或 native sidecar 不可用）：
   - `aegress-init` 追加到用户已有 `initContainers` **之后**，`waitForRedirector: false`；
   - `aegress-redirector` 作为普通容器追加到 `containers`；
   - 用户 init container 在 iptables 安装前运行，且 redirector 尚未启动；此阶段唯一护栏是 Cilium CNP（托管 Pod 只允许 DNS + gateway，而 redirector 未启动时无法经 gateway 出网 → 实际无法出网）。文档必须标注该差异；默认推荐 native 模式。
4. **Pod 索引**：Webhook 不做网络调用；若 ServiceAccount 不存在或策略缓存未同步，按“无策略”走默认拦截注入（gateway 默认拒绝），保证不漏保护。

## 5. CA、注册与证书生命周期

### 5.1 CA 层级

| CA | 私钥位置 | 签发对象 | 生命周期 | 信任分发 |
| --- | --- | --- | --- | --- |
| **Control Root CA** | 控制面 Secret `aegress-control-ca`（建议 KMS/HSM 加密；仅 leader 读取） | controller gRPC serving 证书、webhook serving 证书（SAN `aegress-webhook.aegress-system.svc`）、gateway serving 证书（ServerAuth + ClientAuth） | 根 10 年；叶 7 天（自动续签） | ConfigMap `aegress-trust`（公钥）：redirector 只读挂载、gateway 启动挂载、webhook `caBundle` |
| **Workload Root CA** | 控制面 Secret `aegress-workload-ca` | 每 gateway 专属的 MITM 中间 CA 证书 | 根 10 年；中间 CA 24 小时 | 通过 webhook 注入的 `aegress-init` 写入应用容器 bundle（`workload-ca.crt` + 合并系统根） |
| **Gateway MITM 中间 CA** | 仅该 gateway 进程内存（私钥不出 gateway；CSR 由 gateway 生成） | 动态叶证书（仅该 gateway 内存） | 24 小时，2/3 生命周期（16h）前续签 | 随快照下发的证书链（`[intermediate]`）；叶子证书由 gateway 在 TLS 握手时动态签发 |
| **Gateway Serving Key** | 仅该 gateway 进程内存 | 无（自身为叶证书） | 7 天，2/3 生命周期前续签 | 由 `/readyz`/日志报告 notAfter；`AegressGateway.status` 记录 |

- 根 CA 生成：controller leader 首次启动时用 Go `crypto/ecdsa`（P-256）+ `crypto/x509` 生成自签根并写入 Secret（若 Secret 已存在则加载，不覆盖）。私钥仅 leader 使用。
- 根 CA 轮换（计划）：双信任阶段——先发布新根到信任分发（应用 Pod 在重建时获得新 Workload CA；redirector/gateway 信任包含新旧两 CA）→ 新叶只由新根签发 → 旧叶到期后移除旧根；具体 runbook 属实现阶段交付物。

### 5.2 `Enroll` / `Renew`（gRPC，`:10444`）

```proto
service EnrollmentService {
  rpc Enroll(EnrollRequest) returns (EnrollResponse);
  rpc Renew(RenewRequest) returns (RenewResponse);
}

message EnrollRequest {
  string instance_id = 1;            // 唯一实例 ID（如 Deployment Pod name 或 DaemonSet node+pod）
  string bootstrap_token = 2;        // 来自 Helm 生成的 Secret（仅 gateway Pod 挂载）
  string serving_csr_pem = 3;        // ECDSA P-256 CSR, SAN: aegress-gateway, aegress-gateway.<ns>, ...svc
  string mitm_csr_pem = 4;           // ECDSA P-256 CSR, IsCA 请求（key 在 gateway 内存）
  string node_name = 5;
  string pod_name = 6;
  string mode = 7;                   // node | service
}
message EnrollResponse {
  string gateway_id = 1;
  bytes serving_cert_pem = 2;
  bytes mitm_cert_pem = 3;
  bytes control_ca_pem = 4;
  bytes workload_ca_pem = 5;
  google.protobuf.Timestamp serving_not_after = 6;
  google.protobuf.Timestamp mitm_not_after = 7;
}

message RenewRequest {
  string gateway_id = 1;
  string serving_csr_pem = 2;        // 可选：仅续签即将过期的证书
  string mitm_csr_pem = 3;
}
message RenewResponse {
  bytes serving_cert_pem = 1;
  bytes mitm_cert_pem = 2;
  google.protobuf.Timestamp serving_not_after = 3;
  google.protobuf.Timestamp mitm_not_after = 4;
}
```

- **Enroll 传输**：TLS（server-auth，gateway 用挂载的 `aegress-trust` 校验 controller 证书）；`bootstrap_token` 由 Helm 生成 32 字节随机值写入 Secret `aegress-gateway-bootstrap`（只挂载到 gateway Pod），controller 常量时间比较；token 支持新旧双 token 宽限轮换（Secret 含 `token` 与可选 `previousToken`/`previousTokenExpiresAt`）。
- **Enroll 处理**：只由 leader 服务；校验 token、CSR 签名与 SAN/CN 约束（SAN 必须匹配本集群 gateway 命名规则，禁止任意 SAN）、CSR 公钥算法（仅 ECDSA P-256/P-384，禁 RSA<2048 与 Ed25519 可选）、CSR 中 `IsCA` 请求只用于 MITM 中间 CA（`pathLen=0`）、CSR 不包含私钥；签发：
  - serving 证书（Control CA，SAN 列表固定，EKU ServerAuth + ClientAuth，7d）；
  - MITM 中间 CA 证书（Workload CA，`IsCA=true`、`pathLen=0`、EKU CertSign，URI SAN `spiffe://aegress.io/gateway/<gateway_id>`，24h）；
  - 创建/更新 `AegressGateway` 对象（记录 instance_id、gateway_id、证书指纹、notAfter、node/pod、mode、lastSeen；不存私钥）。
- **Renew 处理**：通过 mTLS（gateway 出示 serving 证书作客户端证书）；controller 校验证书链到 Control CA、未过期、且 `AegressGateway` 存在且指纹匹配（删除注册表对象即吊销）；允许在 2/3 生命周期前续签（提前过多次数的请求被限速/忽略）；返回新证书。`Renew` 也可在 `WatchSnapshots` 流上触发（见 §6），返回新 TLS 材料并触发快照更新。
- **Gateway 启动流程**：读取 `aegress-trust` → 生成 serving 与 MITM 两对 ECDSA P-256 密钥（内存 `zeroize`）→ 用 bootstrap token `Enroll` → 启动 `:15080` 监听与 admin → 拨 `:10444` 建立 `WatchSnapshots` mTLS 双向流 → 收到首个有效快照前 `/readyz` 返回 503（不接新连接或拒绝连接，按实现配置）。
- **失败语义**：bootstrap token 无效/CSR 非法 → 拒绝并有审计日志；controller 不可达 → 指数退避重试（1s→30s + jitter）；已运行 gateway 续签失败时继续使用未过期证书，到期后拒绝新连接并用 bootstrap token 重新 Enroll（若 token 仍有效）。
- 备选增强（待确认）：用 gateway Pod 的 projected ServiceAccount token + TokenReview 替代静态 bootstrap token（消除长期 Secret），或由外部 SPIRE 签发 gateway 证书。

## 6. Snapshot 编译与 gRPC watch 增量块推送

> **推送体积优化**：快照采用 **内容寻址分块（block-level CAS）+ Manifest 提交 + zstd 压缩** 的增量推送模型。数据面只接收它当前不持有的块；未变化块跨版本、跨 gateway、跨 leader 重启复用。

### 6.1 编译输入、分块与输出

**输入**：informer cache 中的全部有效资源（经 §3/设计 02 §6 校验后）、Secret 值（`staticSecret`、client secret/private key、sender constraint 密钥/证书）、`IdentityProvider` 及最新 JWKS、`AegressGateway` 中每个 gateway 的当前证书材料、Refresh Lifecycle Manager 产出的当前 SSO access token。

**分块（Block）策略**：每个块是独立、确定性序列化的不可变字节串，以 `digest = SHA-256(uncompressed_bytes)` 作为块 ID（内容寻址）：

| BlockKind | 分块粒度 | 典型内容 | 更新触发 |
| --- | --- | --- | --- |
| `POLICY` | 每 namespace 一块（`scope=policy:<ns>`） | 该 namespace 通过校验的 EgressPolicy 编译结果、CredentialRuleSet 解析后的引用索引 | 该 namespace 策略/规则集/引用变化 |
| `CREDENTIAL` | 每 provider 一块（`scope=cred:<ns>/<provider>`） | Provider 配置、client auth 材料、staticSecret 值、senderConstraint 私钥/证书 | 对应 provider/Secret/密钥变化 |
| `CREDENTIAL_TOKEN` | 每 refresh provider 一块（`scope=cred-token:<ns>/<provider>`） | Refresh Manager 当前 SSO access token（轮换频繁、体积小） | access token 刷新 |
| `IDENTITY_JWKS` | 每 IdentityProvider 一块（`scope=jwks:<name>`） | issuer、audience、JWKS 公钥、subject 映射 | JWKS/Provider 变化 |
| `GATEWAY_TLS` | 每 gateway 一块（`scope=tls:self`） | 该 gateway 的 serving 证书链 + MITM 中间 CA 证书链（不含私钥） | 注册/续签/CA 轮换 |

- namespace 是策略与凭证引用的自然边界（v1 凭证引用同 namespace，IdentityProvider 按名称全局引用），按 namespace/provider/JWKS/每 gateway 分块可把一次变更影响的块数限制在常数级（通常 1–3 块 + manifest）；空块不生成。
- **确定性序列化**：块内 protobuf 显式排序字段/列表（不使用 map 迭代顺序），同一输入必得同一 digest，便于跨版本、跨 gateway、跨 leader 重启复用与按需重建。
- 块粒度可配置（`snapshot.blockPartition: namespace|provider|global`，默认按上表）；全局单块便于实现但推送体积大，作为兼容/降级选项保留。

**输出**：`SnapshotManifest`（提交标记，含版本、`valid_until`、块引用列表、清单摘要）与按需发送的 `SnapshotBlock`（仅当 gateway 尚未持有该 digest）：

```proto
syntax = "proto3";
package aegress.snapshot.v1alpha1;
import "google/protobuf/timestamp.proto";

service SnapshotService {
  // 数据面主动拨号建立的双向流；控制面在快照变化时流式推送
  rpc WatchSnapshots(stream GatewayMessage) returns (stream ControllerMessage);
}

enum BlockKind {
  BLOCK_KIND_UNSPECIFIED = 0;
  BLOCK_POLICY = 1;
  BLOCK_CREDENTIAL = 2;
  BLOCK_CREDENTIAL_TOKEN = 3;
  BLOCK_IDENTITY_JWKS = 4;
  BLOCK_GATEWAY_TLS = 5;
}

message GatewayMessage {
  oneof msg {
    Hello hello = 1;
    SnapshotAck ack = 2;
    SnapshotNack nack = 3;
    Heartbeat heartbeat = 4;
    RenewalRequest renewal = 5;
  }
}
message Hello {
  string instance_id = 1;
  string gateway_id = 2;
  uint64 last_applied_version = 3;
  string build_version = 4;
  repeated bytes known_block_digests = 5;   // gateway 块缓存中的 digest（≤512；超出/漏报按缺失处理）
}
message SnapshotAck {
  uint64 version = 1;
  google.protobuf.Timestamp applied_at = 2;
  bytes manifest_digest = 3;
}
message SnapshotNack {
  uint64 version = 1;
  string reason = 2;                        // missing_block | digest_mismatch | decompress_error | size_exceeded | version_regression | unsupported_schema | invalid_bundle
  string detail = 3;                        // 不含敏感数据
  repeated bytes missing_digests = 4;
}
message Heartbeat {
  google.protobuf.Timestamp sent_at = 1;
  uint64 active_connections = 2;
  uint64 inflight_requests = 3;
  uint64 dropped_events = 4;
  uint64 applied_version = 5;
  uint64 stale_rejects = 6;
}
message RenewalRequest {
  string serving_csr_pem = 1;
  string mitm_csr_pem = 2;
}

message ControllerMessage {
  oneof msg {
    SnapshotBlock block = 1;                 // 内容寻址块（仅发送 gateway 尚不持有的块）
    SnapshotManifest manifest = 2;           // 提交标记（必须在该版本的块之后到达）
    LeaseRenewal lease = 3;
    EnrollmentMaterial enrollment = 4;       // Renew 响应（新证书 + notAfter）
  }
}
message BlockRef {
  bytes digest = 1;                          // SHA-256(uncompressed_bytes)
  BlockKind kind = 2;
  string scope = 3;                          // 低敏范围标签：policy:<ns> / cred:<ns>/<provider> / cred-token:<ns>/<provider> / jwks:<name> / tls:self
  uint32 compression = 4;                    // 0=none | 1=zstd
  uint64 uncompressed_size = 5;
  uint64 compressed_size = 6;
}
message SnapshotBlock {
  bytes digest = 1;
  BlockKind kind = 2;
  uint32 compression = 3;                    // 0=none | 1=zstd
  uint64 uncompressed_size = 4;
  bytes data = 5;                            // 压缩或原始字节；解压后校验 digest
}
message SnapshotManifest {
  uint64 version = 1;
  google.protobuf.Timestamp valid_until = 2;
  string bundle_schema = 3;                  // "aegress.snapshot.v1alpha1"
  bytes manifest_digest = 4;                 // 对按 digest 排序的 BlockRef 列表 + version + schema 的规范化编码取 SHA-256
  repeated BlockRef blocks = 5;              // 该 gateway 当前应加载的完整块集合（公共块 + 自己的 TLS 块）
  uint64 total_uncompressed_size = 6;
  uint64 total_compressed_size = 7;
}
message LeaseRenewal {
  uint64 version = 1;
  google.protobuf.Timestamp valid_until = 2;
}
message EnrollmentMaterial {
  bytes serving_cert_pem = 1;
  bytes mitm_cert_pem = 2;
  google.protobuf.Timestamp serving_not_after = 3;
  google.protobuf.Timestamp mitm_not_after = 4;
}
```

**推送规则（块先行、Manifest 提交）**：

1. controller 对每条 gateway 流维护 `known_digests`（Hello 的 `known_block_digests` + 本次流已成功发送的块）；新 manifest 计算后，只发送不在该集合中的块，随后发送 `SnapshotManifest` 作为提交点。
2. 块消息自描述（digest/kind/压缩信息）；不同版本的部分块可以交错到达，gateway 按 digest 放入 staging/块缓存；只有收到并成功应用 Manifest 时运行时才切换。
3. 若 controller 发送旧版本块的过程中又产生新版本，直接切换为最新 manifest 的缺失块集合（已发送块仍在 gateway staging/缓存中，按 digest 复用）；每流待发队列只保留最新 manifest 的缺失块 + manifest。
4. `valid_until` 变化不改变块集合，续租只发 `LeaseRenewal`；manifest 的块集合/内容变化才递增 `version`。

**编译算法**（leader）：

1. 从 informer cache 快照当前全部相关对象（记录每个对象的 `resourceVersion` / `generation`）。
2. 逐资源执行 §3.2 / 设计 02 §6 语义校验；无效资源写 `Invalid` 状态与 event；依赖无效资源的策略一并无效。
3. 解析 Secret（标签 `aegress.io/credential=true`、同 namespace、key 存在），值读入内存并 `secrecy` 包装；构造各 `CREDENTIAL` 块；Refresh Manager 当前 access token 构造 `CREDENTIAL_TOKEN` 块（不含 refresh token）。
4. 拉取/使用缓存的 JWKS，构造 `IDENTITY_JWKS` 块与按 namespace 的 `POLICY` 块；为每个已注册 gateway 构造 `GATEWAY_TLS` 块。
5. **脏块检测与 BlockStore**：leader 内存维护内容寻址块存储（key = digest，value = 不可变字节 + kind + refcount，总上限默认 64 MiB）。对每个块计算输入指纹（所依赖对象的 resourceVersion/generation + Secret version + JWKS ETag + 刷新 token generation）；指纹未变直接复用旧块（不重新序列化/压缩），变化才重建并计算 digest，再按块大小决定压缩（默认 zstd level 3；小块或无收益时 `compression=0`）。检查上限：单块未压缩 ≤ 8 MiB、manifest 总未压缩 ≤ 16 MiB（policies ≤ 20,000、rules ≤ 200,000）。
6. 组装每个 gateway 的 `SnapshotManifest`（公共块集合 + 自己的 `GATEWAY_TLS` 块），计算 `manifest_digest` 与 `total_*_size`；若块集合及内容与上一版本完全相同，只续租，不递增 `version`。
7. 用 `ConfigMap aegress-snapshot-meta`（`data.version` 十进制 uint64）乐观锁分配新版本 `version = old + 1`；计算 `valid_until = now + snapshotTtl`（默认 5 分钟）；冲突重试一次。
8. 发布到内存 `SnapshotStore`（当前 manifest 表 + 每 gateway 待发缺失块集合），唤醒推流循环；同 gateway 多次变更合并为最新 manifest。
9. **垃圾回收与安全**：`BlockStore` 保留当前 manifest 引用的块 + 最近 2 个退役版本（总上限 64 MiB，LRU 淘汰；淘汰后需要则重建）；淘汰的敏感块缓冲 `zeroize`（尽力而为）；块只存内存、不落盘。gateway 侧同理（见设计 03 §11）。
10. 记录指标：`snapshot_version`、`snapshot_compile_duration_seconds`、`snapshot_compile_stage_seconds{stage}`、`snapshot_blocks_rebuilt_total{kind}`、`snapshot_blocks_reused_total{kind}`、`snapshot_manifest_bytes`、`snapshot_block_bytes_sent_total{kind}`、`snapshot_block_cache_bytes`、`snapshot_compile_errors_total{reason}`。

**失败语义**：

- 编译失败（超限/编码错误/JWKS 全缺失等）→ 不递增版本、不推送；更新 status/metrics/event；已连接 gateway 在 `valid_until` 过期后 fail-closed。
- 某个资源无效 → 只影响它自身及依赖它的策略（不参与编译），其余块照常编译。
- 版本号持久化在 `aegress-snapshot-meta`；leader 重启后先读取版本再 +1；ConfigMap 丢失时从 `max(已连接 gateway 报告版本)+1` 恢复；文档标注避免删除该 ConfigMap。
- **Leader 切换后的体积优化**：新 leader 从 informer/Secret 重建块；由于块内容寻址且确定性序列化，旧 leader 产生的块 digest 可复现；gateway 重连时在 Hello 中提交 `known_block_digests`，新 leader 跳过 gateway 已持有的块，只发送缺失块 + 新 manifest（通常仅变化部分；`GATEWAY_TLS` 若新 leader 不重签可复用旧块）。

### 6.2 `WatchSnapshots` 双向流生命周期

```mermaid
sequenceDiagram
  participant G as aegress-gateway (Rust)
  participant S as controller leader gRPC :10444
  participant C as Compiler / Refresh Manager
  G->>S: mTLS (serving cert client auth) + WatchSnapshots
  G->>S: Hello{instance_id, last_applied_version, known_block_digests}
  S-->>G: SnapshotBlock{仅 gateway 缺失的块}
  S-->>G: SnapshotManifest{version=42, valid_until, manifest_digest}
  G->>S: SnapshotAck{42, manifest_digest}
  loop 每 10s
    G->>S: Heartbeat{applied_version, stats}
  end
  C->>S: 输入变化 → 仅重建脏块 → 编译 version=43
  S-->>G: SnapshotBlock{仅新/变化块}
  S-->>G: SnapshotManifest{43}
  G->>S: SnapshotAck{43} 或 SnapshotNack{43, missing_digests}
  loop 每 2m（版本未变）
    S-->>G: LeaseRenewal{43, new valid_until}
  end
  G->>S: RenewalRequest{CSRs}
  S-->>G: EnrollmentMaterial{新证书}
  S-->>G: SnapshotBlock{新 GATEWAY_TLS 块}
  S-->>G: SnapshotManifest{44}
```

规则：

1. **认证**：controller gRPC server 要求 mTLS（客户端证书由 Control CA 签发、EKU ClientAuth）；从客户端证书 URI SAN 提取 `gateway_id`，查询 `AegressGateway` 注册表：不存在/证书指纹不匹配/已过期 → `UNAUTHENTICATED`/`PERMISSION_DENIED`，关闭流并计数。gateway 不信任任何未在快照中出现的东西；controller 不需要额外读取 gateway bearer token。
2. **Hello 校验**：首条消息必须是 `Hello`（5 秒超时）；`instance_id` 必须与证书 `gateway_id` 对应实例一致（防证书跨 Pod 复制，可选严格模式）；`known_block_digests` 上限 512 个（超出/格式非法按全量缺失处理），仅用于减少重发；`last_applied_version` 用于诊断。若 `last_applied_version > 当前最新版本`（controller 状态丢失），controller 在 metrics 告警并按当前最新 manifest 推送；gateway 对低于当前版本的 manifest NACK `version_regression` 且不应用。
3. **首次推送**：流建立后 leader 发送当前最新 manifest 中 gateway 缺失的块，随后发送 `SnapshotManifest`；若 manifest 版本与 `manifest_digest` 与 gateway 当前相同，gateway 仅更新 `valid_until` 并 ACK（不重建运行时）；若同版本不同 `manifest_digest`，gateway NACK `invalid_bundle`（controller 异常），保持旧运行时。
4. **变更推送（增量）**：输入变化 → 编译器只重建脏块 → 新 manifest 只携带变化块的引用 → 对该流仅发送新块（`known_digests` 中已有则跳过）+ manifest；每 gateway 队列深度 1（只保留最新块集合 + manifest）；gateway 读取过慢（writer 阻塞/队列满/块发送超时）则关闭流，gateway 自动重连并按 `known_block_digests` 续传缺失块。
5. **ACK/NACK**：gateway 校验所有 `BlockRef`：块存在（缓存或 staging）、压缩/解压后大小与声明一致、digest 匹配、kind 合法、总大小不超上限、schema 支持、版本单调（`version > current` 或同版本同 `manifest_digest`）与 `valid_until` 有效，全部通过才构建运行时并 ACK；任何失败 NACK（附 reason；缺块时附 `missing_digests`），保持旧运行时。controller 收到 `missing_block` 时对同一 manifest 补发缺失块 + manifest（不递增 version，最多重试 1 次，之后等待下次变更或重连）；其他 NACK 不自动重发。controller 更新 `AegressGateway.status`；若 NACK 持续且旧快照 `valid_until` 过期，gateway stale 503。
6. **心跳与租约**：gateway 每 10s 发 `Heartbeat`；controller 每 2 分钟（`snapshotTtl/2`）对未变化版本发送 `LeaseRenewal{version, valid_until=now+snapshotTtl}`；gateway 仅当 version 等于当前运行时更新 `valid_until` 并 ACK（复用 `SnapshotAck{version, manifest_digest}`），版本不一致则忽略并等待 manifest。controller 30s 未收到心跳视为断流；gateway 5s 未收到任何消息可发 Heartbeat 探测（或依赖 TCP keepalive）；断流后指数退避（1s→30s + jitter）重连。
7. **证书续签**：可在同一流上发 `RenewalRequest`；controller 走与 `Renew` 相同的校验签发逻辑，将 `EnrollmentMaterial` 直接返回该流（不走快照块），随后在下一次 manifest 中带新的 `GATEWAY_TLS` 块（若 MITM CA 更新，则同时改变 `snapshot_version` 与 `GATEWAY_TLS` 块）。gateway 在 serving/MITM 证书 2/3 生命周期前触发；收到新证书先热替换 TLS 配置，再 ACK 对应 manifest。
8. **Leader 切换**：旧 leader 失联 → gateway 连接断开进入重连退避；新 leader 读取 `aegress-snapshot-meta` 版本并重建/复用块（§6.1），gateway 重连 Hello 带上 `known_block_digests` 后只补发缺失块；`valid_until` 内 gateway 继续服务；若切换超过 `valid_until`，gateway stale 503，应用新 manifest 后恢复。
9. **背压与资源上限**：每流 writer 有界；最大同时连接 gateway 数上限（如 1000，超出拒绝）；单条 gRPC 消息 ≤ 32 MiB；单块解压后 ≤ 8 MiB、manifest 总未压缩 ≤ 16 MiB；zstd 解压在阻塞池执行并设并发上限（解压炸弹防护：按声明 `uncompressed_size` 限额流式解压）；gateway staging + 块缓存总量 ≤ 32 MiB（当前 manifest 引用的块永不淘汰）；controller BlockStore ≤ 64 MiB 且不持久化历史快照。

### 6.3 Snapshot 内容边界与块缓存

- **块集合包含**：编译后的策略与索引（`POLICY`）、IdentityProvider 配置与 JWKS 公钥（`IDENTITY_JWKS`）、CredentialProvider 配置与 client auth 材料、staticSecret 值、senderConstraint 私钥/证书（`CREDENTIAL`）、Refresh Manager 当前 access token（`CREDENTIAL_TOKEN`）、每个 gateway 自己的证书链（`GATEWAY_TLS`）。
- **不包含**：任何 CA 根私钥、refresh token（只在控制面 Secret 中并由 leader 使用）、bootstrap token、gateway 私钥（只在 gateway 内存）、其他 gateway 的证书。
- 所有 gateway 都收到同一组公共块（v1 的简化：任何 gateway 必须能服务任意 namespace 的策略），各自只多一个 `GATEWAY_TLS` 块。最小权限增强（按 namespace/策略分片下发凭证、独立 CDP 进程/服务）列为待确认与路线图项；分块机制天然支持未来只向指定 gateway 子集下发某些 `CREDENTIAL` 块。
- 块在 controller 与 gateway 均只存内存，不落盘；gateway 收到但尚未被 manifest 引用的块仅在 staging 中保留，切换 manifest 或超时（30s）后丢弃；被替换的旧块在无在途请求引用后释放并 `zeroize`。
- 传输安全：`WatchSnapshots` 全程 mTLS（Control CA），TLS 1.3 优先；无明文回退；每块 digest 校验防止损坏/拼接错误。controller 端日志不打印块内容；`aegressctl snapshot show` 默认只展示 manifest/块摘要并脱敏。

### 6.4 数据面 stale / fail-closed 契约（与控制面协同）

| 状态 | gateway 行为 |
| --- | --- |
| 未收到首个可应用 manifest | `/readyz` 503；拒绝新连接/新请求（或按 `bootstrapPolicy` 严格拒绝） |
| 流正常，版本变化 | 校验缺失块 + manifest 并 ACK/NACK；ACK 后 `ArcSwap` 原子替换运行时 |
| 收到块但 manifest 未到/校验失败 | 块留在 staging（有界），继续使用旧运行时 |
| 流断开，未超过 `valid_until` | 继续用当前运行时服务；重连退避；告警指标 `snapshot_stream_connected=0` |
| 超过 `valid_until` | 新连接/新请求 503 `policy_stale`；`/readyz` 503；已有 keep-alive 连接不再接受新请求 |
| 收到 NACK 的版本 | 保持旧运行时；若旧快照 `valid_until` 过期同样进入 stale |
| 重连成功 | Hello 携带 `last_applied_version` + `known_block_digests`；只接收缺失块与最新 manifest，ACK 后恢复 |

## 7. Refresh-token Lifecycle Manager（单写者）

适用于 `CredentialProvider.spec.type == oauth2RefreshToken`（SSO 预注册 refresh token，见设计 01 §2.3.C）。**只在 leader 运行**。

```text
每个 provider 一个 worker（仅 leader）：
  loop (ticker 30s 或 Secret/spec 变更触发):
    读取 Provider 配置与 refreshToken Secret（同 ns、带标签）
    若当前 access token 未到期且距到期 > refreshSkew（默认 2m）：什么都不做
    否则调用 token endpoint（TLS 校验，clientAuth 按 Provider 配置）：
        grant_type=refresh_token
        refresh_token=<Secret 中的值>
        scope=<配置>
    响应：
      成功：
        新 access_token + expires_in
        若返回新 refresh_token（轮换）：
          用 Secret 的 resourceVersion 作为前置条件 Update/Apply；
          若冲突（409）→ 说明已有更新版本（例如旧 leader 残留写入或管理员更新），
            放弃本次写入、重新读取 Secret 并在必要时报警（不覆盖较新值）
        将 {access_token, expires_at} 保存在 leader 内存
        触发快照重编译/推送（新的 credential_bundle）
        更新 AegressGateway/Provider status condition RefreshHealthy
      401/400（refresh token 失效或已被使用）：
        标记 status condition RefreshFailed / ReauthRequired，停止对该 provider 的自动重试（等待管理员重新预授权并更新 Secret）
        从快照移除该 access token（相关请求 503 credential_unavailable）
      5xx/网络超时：
        指数退避（30s → 5m 上限 + jitter），保留旧 access token 直至其到期；到期后从快照移除并返回 503
```

关键约束与风险：

- **单写者原因**：多数 IdP 在 refresh token rotation 下，旧 refresh token 首次使用即失效；多副本并发刷新会互相踢掉。leader 选举 + 乐观锁写入 + 旧 leader 停止窗口是 v1 的方案。
- **不可消除的窗口**：若旧 leader 在向 IdP 刷新成功之后、回写 Secret 之前失联/被隔离，令牌已被 IdP 轮换而新值丢失。此时新 leader 读取旧 refresh token 刷新会失败 → 必须标记 `ReauthRequired` 并提示管理员重新完成 SSO 一次。该限制属于 IdP refresh token rotation 的固有语义，文档与运维 runbook 必须写明；高保障场景走 Phase 2 `aegress-broker`（外置 KMS/加密存储 + 更严格的单写者 lease/审计）。
- **无刷新令牌泄漏**：refresh token 只在控制面 Secret 与 leader 内存，不进入快照；gateway 只收到 access token 值。
- **无控制面 token 请求放大的风险**：每个 provider 每 30s 至多一次刷新检查；严格的退避与熔断；`RefreshFailed` 后停止自动重试。
- 指标：`aegress_refresh_runs_total{provider,result="ok|rotated|failed|reauth_required"}`、`aegress_refresh_token_expiry_seconds`（按 provider 聚合，不含值）、`aegress_refresh_backoff_seconds`。

## 8. RBAC、HA 与安全基线

### 8.1 控制器权限（草案）

**ClusterRole**：

- `aegress.io`: CRDs（`egresspolicies`、`credentialproviders`、`credentialsets`、`credentialrulesets`、`identityproviders`、`aegressgateways`）get/list/watch；对 `.../status` update/patch；对 `aegressgateways` create/update/patch。
- `""` secrets：get/list/watch（受 `--watch-namespaces` 与 informer label selector 限制；RBAC 本身无法按标签过滤，文档明确其可读命名空间内带标签 Secret 的范围）。
- `""` configmaps：get/list/watch（CA 信任、meta、自身配置）；对 `aegress-snapshot-meta`、`aegress-trust` 等受管 ConfigMap update/patch。
- `""` events：create/patch。
- `""` pods：get/list/watch（Webhook 缓存）；**Namespace 级 Role**（`aegress-system`）：pods patch（只更新自身 leader 标签）。
- `coordination.k8s.io` leases：get/list/watch/create/update/patch。
- `admissionregistration.k8s.io` mutatingwebhookconfigurations：get/list/watch/update/patch（patch `caBundle`）。
- 可选 `tokenreviews`：create（仅当启用 SA token / TokenReview 模式）。

**ServiceAccount**：

- `aegress-controller`：上述权限。
- `aegress-gateway`：零 RBAC（不调用 Kubernetes API；bootstrap token 通过 Secret 卷挂载，由 kubelet 注入，不需要 SA 的 API 权限）。
- 沙箱 Pod 的 ServiceAccount：不需要任何额外 RBAC（kubelet 负责挂载 projected token）。

### 8.2 高可用与安全上下文

- controller Pod：`runAsNonRoot: true`、`readOnlyRootFilesystem: true`、`allowPrivilegeEscalation: false`、`capabilities.drop: [ALL]`、`seccompProfile: RuntimeDefault`；distroless/static 镜像；`priorityClassName: system-cluster-critical`（或高优先级）；`PodDisruptionBudget minAvailable: 1`；反亲和分散到不同节点。
- Webhook 高可用：所有副本服务；启动探针等待 informer cache 同步；`/readyz` 检查 Webhook TLS 证书与 CA 材料可用。
- gRPC 快照服务高可用：leader 标记 Service（§2.1）；leader 切换窗口内 gateway 依赖 `valid_until` 继续服务；监控告警 `snapshot_stream_connected == 0` 持续 > 30s。
- 网络策略：controller 只接受来自 kube-apiserver 的 Webhook（10443，端口由 apiserver 发起，需按集群 CNI 规则配置 host/in-cluster 来源）与来自 gateway Pod 的 10444；metrics 仅监控 namespace；profiling `:6060` 仅 profiling/可观测 namespace（默认关闭）；不出公网。若用 Cilium，为 controller 配 CNP（ingress 允许 gateway/APIServer/monitoring；egress 允许 API Server、IdP JWKS/token endpoint（仅 refresh））。
- 镜像供应链：distroless/static、非 root、SBOM、可选 cosign 签名验证；不使用 shell。

### 8.3 Helm Chart 形态（草案）

```text
deploy/helm/aegress/
  Chart.yaml
  values.yaml
  crds/                          # EgressPolicy, CredentialProvider/Set/RuleSet, IdentityProvider, AegressGateway
  templates/
    controller-deployment.yaml   # replicas, leader election, securityContext
    controller-rbac.yaml
    controller-services.yaml     # aegress-webhook (443→10443), aegress-controller (10444; selector leader label), metrics
    webhook-config.yaml          # MutatingWebhookConfiguration (caBundle patched)
    ca-bootstrap.yaml            # Secrets/ConfigMap 占位由控制器初始化（不硬编码密钥）
    gateway-daemonset.yaml       # mode=node 时
    gateway-deployment.yaml      # mode=service 时
    gateway-service.yaml         # mode=service 时 ClusterIP 15080
    gateway-rbac.yaml            # ServiceAccount + bootstrap Secret（仅 gateway Pod 挂载）
    gateway-pdb.yaml
    cilium-cnp.yaml              # 可选：托管 Pod 基线、gateway 策略、metadata deny
    examples/
```

关键 values：

| value | 默认 | 说明 |
| --- | --- | --- |
| `gateway.defaultMode` | `service` | 建议先用 Service 模式，待 hostPort 在目标 Cilium 版本实测通过后再切 `node`（见 §11） |
| `gateway.deploy` | `service` | `node`（DaemonSet）| `service`（Deployment+Service）| `both` |
| `gateway.namespace` | `aegress-system` | controller 与 gateway 所在 namespace |
| `gateway.serverName` | `aegress-gateway.<ns>.svc` | sidecar 校验名（与拨号地址解耦） |
| `gateway.clusterDomain` | `cluster.local` | 仅用于地址拼接与 SAN |
| `gateway.replicas`（service 模式） | `3` | 反亲和 + PDB |
| `gateway.images.*` | 固定 tag/digest | controller / gateway / redirector / init 分开配置 |
| `identity.audience` | `aegress` | projected token audience |
| `identity.expirationSeconds` | `1800` | K8s 下限 600 |
| `clusterCIDRs` | 常见私网 CIDR 提示值 | **部署时必须按实际 Pod/Service CIDR 收紧**（文档与 helm NOTES 警示） |
| `injection.sidecarMode` | `native` | `native`（K8s ≥1.29）| `classic` |
| `injection.enabled` | `true` | Helm 安装 Webhook |
| `cilium.managePolicies` | `false` | 为 true 时按 `cilium.managedNamespaces` 渲染基线 CNP / metadata deny / gateway CNP |
| `refresh.enabled` | `true` | 启用 Refresh Lifecycle Manager |
| `senderConstraint.enabled` | `false` | 可选发送方约束（schema 始终存在；未启用时非 `none` Provider 标 Invalid） |
| `snapshot.ttl` | `5m` | `valid_until` 窗口；`snapshot.renewInterval` 默认 `2m` |
| `snapshot.maxBytes` | `16Mi` | manifest 总未压缩大小上限 |
| `snapshot.maxBlockBytes` | `8Mi` | 单块未压缩大小上限 |
| `snapshot.blockPartition` | `namespace` | 分块粒度：`namespace`（policy 按 ns、credential 按 provider、JWKS 按 provider、TLS 按 gateway；推荐）或 `global`（降级为全局大块） |
| `snapshot.compression` | `zstd` | 块传输压缩：`zstd`（默认，level 3）或 `none` |
| `snapshot.blockCacheBytes` | `32Mi` | gateway 块缓存上限（含当前 manifest 常驻块） |
| `snapshot.controllerBlockStoreBytes` | `64Mi` | controller leader `BlockStore` 内存上限（当前 + 最近 2 个退役版本） |
| `controller.profiling.enabled` | `false` | 开启 controller `:6060` pprof 监听（需同时放行 profiling NetworkPolicy） |
| `controller.profiling.pyroscopeURL` | `""` | 可选：Pyroscope 推送地址（如 `http://pyroscope.observability.svc:4040`）；为空则仅暴露拉取端点 |
| `controller.profiling.blockProfileRate` / `mutexProfileFraction` | `0` | 仅排障时开启（采样开销/锁竞争观测） |
| `gateway.profiling.enabled` | `false` | 开启 gateway `:15091` 剖析监听（对应设计 03 §10.4） |
| `gateway.profiling.pyroscopeURL` | `""` | 可选：gateway 持续剖析推送地址（pprof 格式） |

## 9. Cilium 集成

### 9.1 责任矩阵（与设计 00 §6 一致）

| 能力 | Cilium | Aegress |
| --- | --- | --- |
| L3/L4 allow/deny、DNS 可见性、metadata 阻断 | **负责**（CNP / CNP Deny） | 不复制；仅 gateway 内对 loopback/link-local/metadata 目标做二次拒绝 |
| 稳定出口 IP / SNAT | **负责**（`CiliumEgressGatewayPolicy` 选择 gateway Pod） | 不实现 |
| 透明捕获 | 允许 sidecar → gateway 的 L4 流量 | **负责**（init iptables + redirector sidecar） |
| L7 域名/路径/method/工具级黑白名单 | Deny 策略不支持 L7/FQDN；**禁止**对托管 Pod 叠加 Cilium L7 | **负责**（PDP） |
| TLS 终止 / MITM / passthrough | 不参与 | **负责**（gateway + Workload CA） |
| 凭证换取/缓存/注入/可选发送方约束 | 不参与 | **负责**（CDP） |

> 禁止事项：不要对 Aegress 托管 Pod 同时应用 Cilium L7 HTTP/DNS/Kafka 规则。Cilium L7 会在 Pod netns 安装指向其自身 Envoy 的 iptables 重定向，与 `aegress-redirector`（15001）冲突并导致双重解密/绕过。Cilium L7 规则可继续用于非 Aegress 托管的普通负载。

### 9.2 托管 Pod 基线 CNP（Service 模式）

```yaml
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: aegress-managed-sandbox-baseline
  namespace: team-a
spec:
  endpointSelector:
    matchLabels:
      aegress.io/injected: "true"
  egress:
    # 1) 允许集群 DNS（解析外部域名）
    - toEndpoints:
        - matchLabels:
            "k8s:io.kubernetes.pod.namespace": kube-system
            "k8s:k8s-app": kube-dns
      toPorts:
        - ports:
            - {port: "53", protocol: UDP}
            - {port: "53", protocol: TCP}
    # 2) 唯一允许的业务出口：到 gateway Pod 的 15080
    - toEndpoints:
        - matchLabels:
            "k8s:io.kubernetes.pod.namespace": aegress-system
            "k8s:app.kubernetes.io/name": aegress-gateway
      toPorts:
        - ports:
            - {port: "15080", protocol: TCP}
```

- 只要该 CNP 选中了 Pod，Cilium 即对该 endpoint 的 egress 进入 default-deny：除 DNS 与 gateway 15080 外的所有出站（含集群内 Service、metadata、公网）都被丢弃。
- 若托管 Pod 需要访问不经过 Aegress 的集群内 L4 依赖（例如镜像仓库缓存），必须显式增加对应 egress 规则并接受其绕过 L7 的风险（文档建议改用 Aegress passthrough 或独立出口路径）。
- DNS 安全：允许 DNS 是解析域名所必需；可选启用 Cilium DNS proxy 并对托管 Pod 加 `toFQDNs` 白名单（仅限制解析域名，不替代 Aegress L7 策略）；DNS 外带风险在安全文档中说明。
- `egressDeny`（Cilium Deny Policies，Cilium ≥1.14/1.9 默认启用 deny 引擎）作为 defense-in-depth，显式拒绝云 metadata：

```yaml
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: aegress-deny-metadata
spec:
  endpointSelector:
    matchLabels:
      aegress.io/injected: "true"
  egressDeny:
    - toCIDRSet:
        - cidr: 169.254.169.254/32
        - cidr: fd00:ec2::254/128
```

（Cilium deny 策略优先于所有 allow；即使基线 CNP 误配 allow 也仍会拒绝 metadata。字段名与支持版本以目标 Cilium 文档为准，需 e2e 验证。）

### 9.3 Gateway Pod CNP

```yaml
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: aegress-gateway-policy
  namespace: aegress-system
spec:
  endpointSelector:
    matchLabels:
      "k8s:app.kubernetes.io/name": aegress-gateway
  ingress:
    # 来自托管沙箱 Pod 的隧道连接
    - fromEndpoints:
        - matchLabels:
            "k8s:io.kubernetes.pod.namespace": team-a     # 或按 namespace 标签/所有托管 namespace
            "k8s:aegress.io/injected": "true"
      toPorts:
        - ports: [{port: "15080", protocol: TCP}]
    # 指标抓取（仅监控 namespace）
    - fromEndpoints:
        - matchLabels:
            "k8s:io.kubernetes.pod.namespace": monitoring
      toPorts:
        - ports: [{port: "15090", protocol: TCP}]
  egress:
    # DNS
    - toEndpoints:
        - matchLabels:
            "k8s:io.kubernetes.pod.namespace": kube-system
            "k8s:k8s-app": kube-dns
      toPorts:
        - ports:
            - {port: "53", protocol: UDP}
            - {port: "53", protocol: TCP}
    # 控制面 Snapshot gRPC (mTLS 10444)
    - toEndpoints:
        - matchLabels:
            "k8s:io.kubernetes.pod.namespace": aegress-system
            "k8s:app.kubernetes.io/name": aegress-controller
      toPorts:
        - ports: [{port: "10444", protocol: TCP}]
    # 上游 API / MCP / IdP token endpoint（443；可按需用 toFQDNs 收紧）
    - toEntities: [world]
      toPorts:
        - ports: [{port: "443", protocol: TCP}]
```

- 实际部署按集群网络模型调整 `fromEndpoints`（跨 namespace 选择需要 Cilium 策略允许跨 ns 的 label 选择，可用 `io.kubernetes.pod.namespace` 或 namespace 标签）；Helm 模板可按 `cilium.managedNamespaces` 生成逐 namespace ingress 规则。
- gateway 不访问 Kubernetes API；egress 不需要 6443。若启用外部 OIDC JWKS 拉取/refresh，那是 controller 的 egress，不是 gateway。

### 9.4 稳定出口 IP：`CiliumEgressGatewayPolicy` 选择 gateway Pod

```yaml
apiVersion: cilium.io/v2
kind: CiliumEgressGatewayPolicy
metadata:
  name: aegress-gateway-egress
spec:
  selectors:
    - podSelector:
        matchLabels:
          "k8s:app.kubernetes.io/name": aegress-gateway
  destinationCIDRs:
    - "0.0.0.0/0"          # 仅外部目的被 SNAT；不要包含集群/Service CIDR
  excludedCIDRs:
    - "10.0.0.0/8"         # 示例：按实际 Pod/Service CIDR 排除（避免拦截 controller/DNS 流量）
  egressGateway:
    nodeSelector:
      matchLabels:
        egress-gateway: "true"
    interface: eth0
```

- 前提（来自调研）：Cilium eBPF masquerade 与 kube-proxy replacement 启用；gateway Pod 调度到带 `egress-gateway=true` 的节点（service 模式用 nodeSelector/affinity；node 模式天然覆盖所有节点，但出口节点由 policy 的 nodeSelector 决定）；Cilium 版本与配置组合需验证（不要与 kvstore identity、Cluster Mesh、CiliumEndpointSlice 不兼容特性叠加）。
- `CiliumEgressGatewayPolicy` 选择的是 **gateway Pod**（不是业务沙箱 Pod）；沙箱 Pod 到 gateway 的流量不需要 Egress Gateway SNAT（同集群直达 gateway 15080）。
- 新 Pod 生效存在延迟；对需要严格固定出口 IP 的审计场景，等待 policy status 就绪并观察 `cilium_egress_gateway_*` 指标；运营 runbook 中说明。

### 9.5 两种数据面模式的 Cilium 注意点与验证计划

| 关注点 | Service 模式（推荐默认） | DaemonSet node 模式 |
| --- | --- | --- |
| sidecar → gateway 寻址 | ClusterIP Service `aegress-gateway:15080` → 后端 gateway Pod | 节点 IP:15080（hostPort） |
| Cilium 策略匹配 | `toEndpoints` 匹配 gateway Pod label（NAT 后 identity）或 `toServices` | hostPort 走节点地址；托管 Pod 的 egress 规则需匹配目的节点 IP / `toEntities: [host]` / 或 Cilium 在 socket 层完成 hostPort 转换 |
| 策略可达性风险 | 低；Cilium 原生 Service 路径 | **中**：`kubeProxyReplacement=true` 时 Cilium eBPF hostPort 可能在 socket 层重定向，导致 CNP 对节点 IP:15080 的 egress 规则未按预期匹配/被绕过；需实测 |
| 回退 | — | 回退 Service 模式；或 Cilium Local Redirect Policy（LRP）；或 hostNetwork + Cilium Host Firewall（策略模型不同，需评估） |
| 稳定出口 IP | `CiliumEgressGatewayPolicy` 选择 gateway Pod + nodeSelector | 同左（把 gateway 调度/出口绑定到带标签节点） |

**kind + Cilium 验证矩阵（实现阶段必须执行）**：

1. `kind` + 目标版本 Cilium（`kubeProxyReplacement=true`，eBPF masquerade）部署 Aegress Service 模式：验证托管 Pod 仅能访问 DNS + gateway 15080，直连公网/集群内非允许目标被丢；gateway 可达上游。
2. 同集群部署 node 模式：验证 sidecar 到 `<nodeIP>:15080` 的可达性与 CNP 策略可见性（分别测试 `toEndpoints`、`toEntities: [host]`、LRP 三种写法）；若 hostPort 路径策略语义不符合预期，记录结果并把默认模式定为 Service。
3. `egressDeny` metadata 阻断 + Cilium Egress Gateway 稳定源 IP（观察上游看到 SNAT 后的固定 IP）。
4. 对托管 Pod 叠加 Cilium L7 规则的负向测试（预期破坏 redirector，作为文档中“禁止叠加”的证据）。
5. 升级/回滚与 leader 切换测试：controller leader 切换期间 gateway 持续服务；快照 `valid_until` 过期后 503；新 leader 恢复推送。

## 10. 可观测性、CLI 与运维接口

### 10.1 Controller 指标（低基数）

- `aegress_controller_reconcile_total{kind,result}`
- `aegress_controller_snapshot_version`、`aegress_controller_snapshot_compile_duration_seconds`、`aegress_controller_snapshot_compile_stage_seconds{stage}`、`aegress_controller_snapshot_manifest_bytes`、`aegress_controller_snapshot_blocks_rebuilt_total{kind}`、`aegress_controller_snapshot_blocks_reused_total{kind}`、`aegress_controller_snapshot_block_bytes_sent_total{kind}`、`aegress_controller_snapshot_block_store_bytes`、`aegress_controller_snapshot_compile_errors_total{reason}`
- `aegress_controller_snapshot_gateways_connected`、`aegress_controller_snapshot_ack_total{result}`、`aegress_controller_snapshot_nack_total{reason}`
- `aegress_controller_enroll_total{result}`、`aegress_controller_renew_total{result}`
- `aegress_controller_refresh_total{provider,result}`、`aegress_controller_cert_expiry_seconds{kind}`（min across gateways）
- `aegress_controller_leader`（0/1）、`aegress_controller_webhook_requests_total{result}`

### 10.2 事件与诊断

- CRD events：`InvalidPolicy`、`InvalidCredentialProvider`、`InvalidCredentialRuleSet`、`AmbiguousCredentialRule`、`UnreachableCredentialHost`、`PassthroughDestinationUnbound`、`RefreshFailed`、`ReauthRequired`、`WebhookRejected`（opt-in 但不受支持）、`EnrollSucceeded`。
- `aegressctl`（规划）：`status`（controller/leader/CA 到期）、`gateways list`、`snapshot show --redacted`、`policy explain <ns> <sa> <host> <path> <method>`（离线用当前快照重放 PDP，不访问数据面）、`pods stale-interception`（基于 `aegress.io/interception-digest` 对比当前策略）。

### 10.3 性能剖析与瓶颈分析（Go 控制面，默认关闭）

控制面瓶颈集中在 **快照编译/序列化、gRPC 推送 fan-out、informer 缓存与 Webhook 处理**，以及 leader 上的 **Refresh/CA/Enroll** 低频重活：

- **标准 Go 工具（v1 即预留）**：
  - 独立监听 `:6060`，使用 `net/http/pprof`：`/debug/pprof/profile?seconds=30`（CPU）、`/debug/pprof/heap`、`/debug/pprof/allocs`、`/debug/pprof/goroutine?debug=2`、`/debug/pprof/block`、`/debug/pprof/mutex`、`/debug/pprof/trace?seconds=5`；
  - `runtime/metrics` 周期采集并导出为 Prometheus 文本（`/debug/pprof/runtime` 或 metrics 中 `go_*`/`process_*` 标准 collector）；开启 block/mutex profile 通过 Helm 值（默认速率 0，排障时临时开启）；
  - 常用分析命令：`go tool pprof http://<pod>:6060/debug/pprof/profile?seconds=30`、`go tool pprof -http=:8080 <heap>`、`go tool trace`；CI 基准 `go test -bench . -cpuprofile/-memprofile`。
- **持续剖析（Phase 1.5 可选）**：集成 `grafana/pyroscope-go` push 模式（或由 Alloy 抓取 `:6060`），标签仅 `service=aegress-controller`、`component=controller|webhook|compiler|refresh`、`role=leader|follower`、`pod`；CPU 采样 ≤ 100Hz、堆采样 512KiB（默认）且可配；`controller.profiling.pyroscopeURL` 为空时完全不启用。
- **Webhook 与编译阶段打点**：
  - Webhook：`aegress_controller_webhook_requests_total{result}`、`aegress_controller_webhook_duration_seconds`、注入决策结果计数（注入/跳过/拒绝，低基数 reason）；
  - 编译：`aegress_controller_snapshot_compile_duration_seconds`、按阶段细分 `aegress_controller_compile_stage_seconds{stage="validate|resolve_secrets|serialize|digest|persist|fanout"}`；
  - 推送：`aegress_controller_snapshot_gateway_queue_depth`、`aegress_controller_snapshot_bytes_sent_total`、每流写超时/断流次数；
  - 刷新与证书：`aegress_controller_refresh_duration_seconds{provider,result}`、`aegress_controller_ca_sign_duration_seconds`；
  - controller-runtime workqueue 指标（depth/adds/latency/retries）与 gRPC server 指标（handled_total / handling_seconds，标准 `go-grpc-prometheus` 风格）。
- **瓶颈分析路径**：CPU 高 → CPU profile（关注 protobuf 序列化、Secret resolve/拷贝、JWKS 解析、fan-out 写阻塞、JSON patch 生成）；Go 堆/GC → heap/allocs + `go_gc_duration_seconds` + `runtime/metrics`，检查 informer 缓存引用与快照临时对象；goroutine 堆积 → goroutine profile + gRPC 流状态（慢 gateway 导致 writer 阻塞时应有界断流）；锁竞争 → block/mutex profile + workqueue 重试；leader 切换慢 → `runtime/trace` 查看调度/GC 停顿与 Lease 续约耗时。
- **安全与开销约束**：
  - `:6060` 默认关闭，仅集群内绑定 Pod IP，NetworkPolicy 仅允许 profiling/可观测命名空间；可选 Bearer token（来自仅调试命名空间可见的 Secret）；
  - pprof 端点视为敏感调试接口：CPU profile 限单并发、最长 60s（并发请求 429）；heap profile 视为可能包含内部数据结构路径，不得暴露给租户或公网；禁止暴露任意文件下载或变量转储端点；
  - 剖析采集/上传不阻塞请求处理路径；Pyroscope 推送失败丢弃并计数，不影响控制面；
  - 发布构建保留符号（Go 二进制默认含符号表；可另发剥离符号版本 + 独立 debuginfo/符号归档用于线上火焰图，distroless 镜像体积与符号按发布策略权衡）。

## 11. 待确认项（控制面与 Cilium）

1. **快照服务的可用性方案**：leader 专用 Service（leader patch 自身 Pod label，需 namespace 级 pods patch 权限）是否可接受？还是所有副本转发到 leader / 共享快照存储？端口拆分 `10443`（Webhook）与 `10444`（gRPC）是否合适？
2. **gateway 注册认证**：bootstrap token Secret（v1 草案）还是 projected ServiceAccount token + TokenReview（少一个长期 Secret）？是否需要外部 SPIRE 签发 gateway 证书？
3. **Snapshot 凭证范围**：v1 全量广播 `credential_bundle` 到所有 gateway 是否可接受？何时引入 namespace/策略分片或独立 CDP 服务？
4. **Secret 读取范围**：默认集群范围（开箱即用）还是强制 `--watch-namespaces`？是否需要把凭证控制器拆分为独立 Deployment（更小 RBAC）？
5. **CRD 命名与形态**：`IdentityProvider` / `AegressGateway` 的 Kind、作用域与字段定稿；`AegressGateway` 用 CRD 还是 ConfigMap/Lease？
6. **Helm 默认网关模式**：建议 `service` 作为默认，`node` 在 Cilium hostPort 验证通过后可选；是否同意？
7. **Cilium 最低版本与 CNP 字段**：`egressDeny` / `CiliumEgressGatewayPolicy` / hostPort 行为需按目标版本（基线 TBD，建议 Cilium ≥1.15 验证）确认；是否由控制器自动管理 CNP（`cilium.managePolicies`）还是仅提供 Helm 模板？
8. **Native sidecar 基线**：K8s ≥1.29 为默认前提，classic 模式仅作兼容回退；是否需要在 v1 支持更旧 K8s？
9. **Webhook 重入策略**：`reinvocationPolicy: Never` 还是 `IfNeeded`（处理其他 mutating webhook 先后顺序）？
10. **控制面高可用规模**：单 leader 推送所有 gateway 的容量上限（目标 1000 gateway、16 MiB manifest、2m 续租）是否满足首期部署？何时需要按 gateway 分片？
11. **增量分块与体积默认值**：分块粒度（namespace/provider/JWKS/每 gateway TLS）与默认值（`blockPartition=namespace`、zstd level 3、单块 8 MiB、gateway 块缓存 32 MiB、controller BlockStore 64 MiB）是否接受？是否需要为极大 namespace 再按 credential rule 或 policy 哈希细分？块缓存是否始终内存-only（不落盘）？
