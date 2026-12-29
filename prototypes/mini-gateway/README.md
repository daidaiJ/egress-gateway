# mini-gateway 原型

这是用于验证 `方案.md` 中出口流量控制与凭证注入可行性的最小 Go 原型，也是后续 Rust 数据面的可执行协议规格（oracle）。

## 结构

- `cmd/mini-gateway`：单二进制，子命令 `gateway`、`redirector`、`pki`、`mint-token`、`echo-upstream`
- `internal/poc`
  - `proxyproto.go`：PROXY protocol v2 编解码 + TLV 0xE0
  - `jwt.go`：ES256/RS256 JWKS 验签（iss/aud/exp/nbf/sub）
  - `clienthello.go`：TLS ClientHello SNI 提取
  - `gateway.go`：外层 TLS 隧道、身份验签、SNI 预检、MITM、HTTP/1.1+2、L7 策略与凭证注入
  - `policy.go`：deny-overrides / allow-list / 凭证规则匹配、路径规范化
  - `origdst_linux.go`、`mark_linux.go`：`SO_ORIGINAL_DST` 与 `SO_MARK`
  - `pki.go`：自包含测试 PKI 与 token 铸造
- `policy.example.json`：示例策略（team-a/research-agent）
- `e2e/`
  - `run-e2e.sh`：在单容器内跑完整链路（14 项断言）
  - `run-daemonset-e2e.sh`：跨 netns 的 DaemonSet 拓扑（Pod 内 redirector + 节点级网关）
  - `run-ha-e2e.sh`：双网关实例的主备 failover（`--gateway-addr a,b`）
  - `run-bench.sh`、`bench.py`：直连上游 vs 经网关的延迟基线
  - `envoy/`：Envoy PROXY v2/TLV 边界对比（`run.sh` + `envoy.yaml` + 客户端）

## 运行

依赖：Linux、Docker（`--cap-add NET_ADMIN --cap-add NET_RAW`）、Go ≥ 1.24（仅重新编译时需要）。

```bash
# 编译 Linux 二进制
cd prototypes/mini-gateway
GOOS=linux GOARCH=amd64 go build -o bin/mini-gateway-linux ./cmd/mini-gateway

# 将 bin/mini-gateway-linux、policy.example.json、e2e/run-e2e.sh 放进一个可写目录（如容器的 /tmp/run）
WORK=/tmp/run bash e2e/run-e2e.sh
WORK=/tmp/run bash e2e/run-bench.sh

# DaemonSet 拓扑（Pod 内 redirector -> 节点网关 hostPort）
WORK=/tmp/run bash e2e/run-daemonset-e2e.sh

# 双实例主备 failover
WORK=/tmp/run bash e2e/run-ha-e2e.sh

# Envoy 边界对比：需要 higress/gateway:2.1.9-envoy136 镜像（内含 Envoy 1.36.4）
bash e2e/envoy/run.sh /tmp/envoy-dir /tmp/pki-dir
```

说明：
- `run-e2e.sh` 会在容器内创建 `gwuser` 低权限用户，网关与上游以该用户运行；iptables 匹配 `--uid-owner` 与 `--mark 1` 放行其出站，其余 443 流量 REDIRECT 到 redirector。
- DaemonSet 模式下每个节点运行两个实例（hostPort 15080/15081），redirector 的 `AEGRESS_GATEWAY_ADDR` 用逗号分隔实现建连失败切换；见 `deploy/daemonset-ha.yaml` 示意清单。
- 所有测试产物都在容器内，退出即清理；不需要 Kubernetes。
- 实测结果与评估结论见 [`docs/research/02-prototype-evaluation.md`](../../docs/research/02-prototype-evaluation.md)。
