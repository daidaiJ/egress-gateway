#!/usr/bin/env bash
set -u
NET=aegress-eval
DIR=${1:-/tmp/aegress-poc/envoy}
CERTS=${2:-/tmp/aegress-poc/pki}
docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
cp "$CERTS/gateway-serving.crt" "$DIR/gateway-serving.crt"
cp "$CERTS/gateway-serving.key" "$DIR/gateway-serving.key"
chmod 644 "$DIR/gateway-serving.key"
cleanup() { docker rm -f env-echo env-envoy >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker rm -f env-echo env-envoy >/dev/null 2>&1 || true
docker run -d --name env-echo --network "$NET" --network-alias env-echo -v "$DIR:/app:ro" python:3.12-slim python3 /app/echo.py >/dev/null
docker run -d --name env-envoy --network "$NET" --network-alias env-envoy \
  -v "$DIR:/etc/envoy-eval:ro" -v "$CERTS:/certs:ro" \
  higress/gateway:2.1.9-envoy136 \
  /usr/local/bin/envoy -c /etc/envoy-eval/envoy.yaml --log-level info >/dev/null
sleep 2
echo "=== envoy startup log ==="
docker logs env-envoy 2>&1 | tail -8
echo "=== TEST 1: raw PROXY v2 + TLV 0xE0 -> TCP proxy ==="
docker run --rm --network "$NET" -v "$DIR:/app:ro" python:3.12-slim python3 /app/client.py raw env-envoy 15081
echo "--- envoy log ---"
docker logs env-envoy 2>&1 | grep -E 'PROXYLOG|proxy_proto|error' | tail -5
echo "=== TEST 2: PROXY v2 before TLS (proxy_then_tls) ==="
docker run --rm --network "$NET" -v "$DIR:/app:ro" python:3.12-slim python3 /app/client.py proxy_then_tls env-envoy 15082
echo "=== TEST 3: TLS handshake first, then PROXY v2 inside TLS (Aegress pattern) ==="
docker run --rm --network "$NET" -v "$DIR:/app:ro" python:3.12-slim python3 /app/client.py tls_then_proxy env-envoy 15082
echo "=== envoy stats ==="
docker run --rm --network "$NET" --entrypoint sh higress/gateway:2.1.9-envoy136 -c 'curl -s http://env-envoy:9901/stats | grep -E "listener.*proxy_proto|proxy_proto" | head -15' 2>&1
echo "=== cleanup ==="
cleanup
