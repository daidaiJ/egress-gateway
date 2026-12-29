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
  - `run-e2e.sh`：80/443 透明网关端到端验证（6 项断言 + SNI 叶证书校验）

## 运行

依赖：Linux、Docker（`--cap-add NET_ADMIN --cap-add NET_RAW`）、Go ≥ 1.24（仅重新编译时需要）、openssl（证书校验）。

```bash
# 编译 Linux 二进制
cd prototypes/mini-gateway
GOOS=linux GOARCH=amd64 go build -o bin/mini-gateway-linux ./cmd/mini-gateway

# 把 bin/mini-gateway-linux、policy.example.json、e2e/run-e2e.sh 放进可写目录（如容器 /tmp/run）
WORK=/tmp/run bash e2e/run-e2e.sh
```

说明：
- 透明模式只处理 TCP 443/80：Pod 内 iptables REDIRECT 443 到网关 TLS 端口（15080）、80 到 HTTP 端口（15081）；443 读取 ClientHello SNI 并用内部 CA 现签叶证书终止 TLS，80 读取 Host 头，随后做策略与凭证注入；不依赖 `SO_ORIGINAL_DST` 或任何自定义隧道。
- `e2e/run-e2e.sh` 在容器内创建低权限 `gwuser` 运行网关/上游，iptables 按 UID 排除网关自身出站；覆盖 HTTPS POST 凭证注入、HTTP/2 协商、HTTPS 403、blocked 主机 TLS 预检拒绝、HTTP/80 放行与拒绝，以及叶证书链校验。
- `deploy/daemonset.yaml` 是节点级部署示意（hostNetwork DaemonSet，443→15080、80→15081）。
- 实测结果与选型见 [`docs/research/02-prototype-evaluation.md`](../../docs/research/02-prototype-evaluation.md)。
