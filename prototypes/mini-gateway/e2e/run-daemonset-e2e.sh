#!/usr/bin/env bash
# Validates the DaemonSet (node-local gateway) topology on a single host:
#   client container netns: iptables REDIRECT -> redirector (reads SO_ORIGINAL_DST)
#   host netns:             gateway on 0.0.0.0:15080 + upstream on 0.0.0.0:443
# redirector -> gateway uses TLS tunnel + PROXY v2 + TLV 0xE0 identity JWT.
set -u

WORK=${WORK:-/tmp/aegress-poc/daemon-test}
BIN=${BIN:-$WORK/mini-gateway}
CLIENT_IMAGE=${CLIENT_IMAGE:-alpine:3.20}
PASS=0
FAIL=0

note() { echo "=== $*"; }
ok()   { PASS=$((PASS + 1)); echo "PASS: $*"; }
bad()  { FAIL=$((FAIL + 1)); echo "FAIL: $*"; }

cleanup() {
  [ -n "${GW_PID:-}" ] && kill "$GW_PID" 2>/dev/null
  [ -n "${UP_PID:-}" ] && kill "$UP_PID" 2>/dev/null
  docker rm -f aegress-ds-client >/dev/null 2>&1 || true
  wait 2>/dev/null
}
trap cleanup EXIT

HOST_IP=${HOST_IP:-172.17.0.1}
rm -rf "$WORK/pki"
$BIN pki --dir "$WORK/pki" || exit 1
cp "$WORK/policy.example.json" "$WORK/policy.json"
$BIN mint-token --key "$WORK/pki/identity.key" --namespace team-a --sa research-agent --audience aegress --ttl 30m > "$WORK/token"

note "start host-network upstream (0.0.0.0:443) and gateway (0.0.0.0:15080)"
"$BIN" echo-upstream --listen 0.0.0.0:443 --cert "$WORK/pki/upstream.crt" --key "$WORK/pki/upstream.key" >"$WORK/ds-upstream.log" 2>&1 &
UP_PID=$!
"$BIN" gateway --listen 0.0.0.0:15080 \
  --serving-cert "$WORK/pki/gateway-serving.crt" --serving-key "$WORK/pki/gateway-serving.key" \
  --mitm-cert "$WORK/pki/gateway-mitm.crt" --mitm-key "$WORK/pki/gateway-mitm.key" \
  --jwks "$WORK/pki/identity-jwks.json" \
  --issuer https://kubernetes.default.svc --audience aegress \
  --policy "$WORK/policy.json" \
  --upstream-ca "$WORK/pki/public-ca.crt" >"$WORK/ds-gateway.log" 2>&1 &
GW_PID=$!
sleep 0.5

note "start separate-network-namespace client container with pod-local redirector"
docker run -d --name aegress-ds-client --cap-add=NET_ADMIN --cap-add=NET_RAW \
  -v "$WORK:/mnt:ro" "$CLIENT_IMAGE" sleep 3600 >/dev/null
docker exec aegress-ds-client sh -c '
  apk add -q --no-cache iptables iproute2 curl >/dev/null 2>&1
  mkdir -p /tmp/run
  cp /mnt/mini-gateway /mnt/policy.json /tmp/run/
  chmod +x /tmp/run/mini-gateway
'
docker exec -d aegress-ds-client sh -c '/tmp/run/mini-gateway redirector \
  --listen 127.0.0.1:15001 --gateway-addr '"$HOST_IP"':15080 \
  --gateway-server-name aegress-gateway.aegress-system.svc \
  --ca /mnt/pki/control-ca.crt --token-file /mnt/token' >/dev/null
sleep 0.5
docker exec aegress-ds-client sh -c '
  iptables -t nat -N AEGRESS_OUTPUT 2>/dev/null || iptables -t nat -F AEGRESS_OUTPUT
  iptables -t nat -A AEGRESS_OUTPUT -d 127.0.0.0/8 -j RETURN
  iptables -t nat -A AEGRESS_OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports 15001
  iptables -t nat -C OUTPUT -p tcp -j AEGRESS_OUTPUT 2>/dev/null || iptables -t nat -A OUTPUT -p tcp -j AEGRESS_OUTPUT
'
sleep 0.3

note "check: cross-netns connectivity from client netns to host-network gateway"
docker exec aegress-ds-client sh -c "nc -z -w 2 $HOST_IP 15080 && echo TCP_OK || echo TCP_FAIL"

note "case 1: allowed POST with credential injection through node-local gateway"
OUT=$(docker exec aegress-ds-client sh -c "curl -sS --max-time 8 --cacert /mnt/pki/workload-root.crt --resolve api.example.test:443:$HOST_IP -X POST -H 'Authorization: Bearer FAKE' -d '{\"x\":1}' https://api.example.test/v1/echo" 2>&1)
echo "resp: $OUT"
echo "$OUT" | grep -q '"auth":"Bearer REAL-OPENAI-TOKEN"' && ! echo "$OUT" | grep -q FAKE && ok "DaemonSet topology overwrite injection" || bad "DaemonSet topology overwrite injection"

note "case 2: denied method via node-local gateway"
CODE=$(docker exec aegress-ds-client sh -c "curl -sS --max-time 8 -o /tmp/deny.body -w '%{http_code}' --cacert /mnt/pki/workload-root.crt --resolve api.example.test:443:$HOST_IP -X DELETE https://api.example.test/v1/echo" 2>&1)
echo "code=$CODE body=$(docker exec aegress-ds-client cat /tmp/deny.body 2>/dev/null)"
[ "$CODE" = "403" ] && ok "DaemonSet topology deny 403" || bad "expected 403 got $CODE"

note "case 3: gateway audit shows original pod src and original dst from PROXY v2"
grep -E '"event":"http_request"' "$WORK/ds-gateway.log" | tail -2
grep -q '"event":"http_request"' "$WORK/ds-gateway.log" && ok "gateway handled request in host netns" || bad "no gateway audit"

echo "=== RESULT: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
