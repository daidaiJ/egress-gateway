#!/usr/bin/env bash
# End-to-end validation of the transparent node-gateway mode:
#   iptables in the same netns REDIRECTs 443/80 to the gateway listen port.
#   HTTPS (443): SNI peek + dynamic leaf cert from workload root CA + MITM + L7 policy.
#   HTTP  (80):  plain HTTP host/URL rewrite + L7 policy.
set -u
WORK=${WORK:-/tmp/run}
BIN=${BIN:-$WORK/mini-gateway}
PASS=0
FAIL=0
note(){ echo "=== $*"; }
ok(){ PASS=$((PASS+1)); echo "PASS: $*"; }
bad(){ FAIL=$((FAIL+1)); echo "FAIL: $*"; }

cleanup() {
  for p in ${GW_PID:-} ${GW_LOG_PID:-} ${UP_PID:-} ${UP80_PID:-}; do kill "$p" 2>/dev/null; done
  for p in ${GW_PID:-} ${GW_LOG_PID:-} ${UP_PID:-} ${UP80_PID:-}; do wait "$p" 2>/dev/null; done
  iptables -t nat -F AEGRESS_OUTPUT 2>/dev/null || true
  iptables -t nat -D OUTPUT -p tcp -j AEGRESS_OUTPUT 2>/dev/null || true
  iptables -t nat -X AEGRESS_OUTPUT 2>/dev/null || true
}
trap cleanup EXIT

IP=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1)
[ -z "$IP" ] && { echo "no global IPv4"; exit 1; }
$BIN pki --dir "$WORK/pki" || exit 1
cp "$WORK/policy.example.json" "$WORK/policy.json"
if ! id gwuser >/dev/null 2>&1; then
  (useradd --system --no-create-home --shell /sbin/nologin gwuser 2>/dev/null || adduser -S -D -H -s /sbin/nologin gwuser 2>/dev/null)
fi
GW_UID=$(id -u gwuser)
mkdir -p "$WORK/run" && chmod 777 "$WORK/run"
chmod -R a+rX "$WORK/pki" && chmod a+r "$WORK/policy.json" && chmod 755 "$BIN"

note "start transparent gateway on :15080 (uid gwuser) and upstreams :443/:80"
su -s /bin/sh gwuser -c "$BIN gateway --mode transparent --transparent-identity team-a/research-agent --listen 0.0.0.0:15080 --tls-listen 0.0.0.0:15080 --http-listen 0.0.0.0:15081 --serving-cert $WORK/pki/gateway-serving.crt --serving-key $WORK/pki/gateway-serving.key --mitm-cert $WORK/pki/gateway-mitm.crt --mitm-key $WORK/pki/gateway-mitm.key --jwks $WORK/pki/identity-jwks.json --issuer https://kubernetes.default.svc --audience aegress --policy $WORK/policy.json --upstream-ca $WORK/pki/public-ca.crt" >"$WORK/trans-gateway.log" 2>&1 &
GW_PID=$!
su -s /bin/sh gwuser -c "$BIN echo-upstream --listen $IP:443 --cert $WORK/pki/upstream.crt --key $WORK/pki/upstream.key" >"$WORK/trans-upstream.log" 2>&1 &
UP_PID=$!
su -s /bin/sh gwuser -c "$BIN echo-upstream --plain-http --listen $IP:80" >"$WORK/trans-upstream80.log" 2>&1 &
UP80_PID=$!
sleep 0.6

note "install iptables REDIRECT in same netns (exclude gw user)"
iptables -t nat -N AEGRESS_OUTPUT 2>/dev/null || iptables -t nat -F AEGRESS_OUTPUT
iptables -t nat -A AEGRESS_OUTPUT -m owner --uid-owner "$GW_UID" -j RETURN
iptables -t nat -A AEGRESS_OUTPUT -d 127.0.0.0/8 -j RETURN
iptables -t nat -A AEGRESS_OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports 15080
iptables -t nat -A AEGRESS_OUTPUT -p tcp --dport 80 -j REDIRECT --to-ports 15081
iptables -t nat -C OUTPUT -p tcp -j AEGRESS_OUTPUT 2>/dev/null || iptables -t nat -A OUTPUT -p tcp -j AEGRESS_OUTPUT
iptables -t nat -L AEGRESS_OUTPUT -n | head -8

CURL="curl -sS --max-time 8 --cacert $WORK/pki/workload-root.crt"

note "case 1: HTTPS 443 transparent, SNI leaf cert minted, POST credential injection"
OUT=$($CURL --resolve api.example.test:443:$IP -X POST -H 'Authorization: Bearer FAKE' -d '{"x":1}' https://api.example.test/v1/echo 2>&1)
echo "resp: $OUT"
echo "$OUT" | grep -q '"auth":"Bearer REAL-OPENAI-TOKEN"' && ! echo "$OUT" | grep -q FAKE && ok "HTTPS transparent + overwrite inject" || bad "HTTPS transparent"

note "case 2: HTTPS HTTP/2 (gRPC-like transport) over MITM"
OUT=$($CURL --http2 --resolve api.example.test:443:$IP -X POST -d '{}' -w '\nHTTP_VERSION=%{http_version}' https://api.example.test/v1/echo 2>&1)
echo "resp: $OUT"
echo "$OUT" | grep -q 'HTTP_VERSION=2' && ok "HTTP/2 negotiated on transparent MITM" || bad "HTTP/2"

note "case 3: HTTPS deny rule (DELETE /v1/echo)"
CODE=$($CURL -o "$WORK/run/d.body" -w '%{http_code}' --resolve api.example.test:443:$IP -X DELETE https://api.example.test/v1/echo 2>&1)
echo "code=$CODE body=$(cat "$WORK/run/d.body" 2>/dev/null)"
[ "$CODE" = "403" ] && ok "HTTPS deny 403" || bad "HTTPS deny expected 403 got $CODE"

note "case 4: blocked host rejected at TLS preflight (no cert)"
$CURL --resolve blocked.example.test:443:$IP https://blocked.example.test/health >"$WORK/run/b.body" 2>"$WORK/run/b.err"
RC=$?
echo "rc=$RC err=$(cat "$WORK/run/b.err")"
[ $RC -ne 0 ] && grep -q tls_preflight_denied "$WORK/trans-gateway.log" && ok "preflight deny" || bad "preflight deny"

note "case 5: HTTP 80 transparent, allowed GET /health"
OUT=$(curl -sS --max-time 8 --resolve api.example.test:80:$IP http://api.example.test/health 2>&1)
echo "resp: $OUT"
echo "$OUT" | grep -q '"path":"/health"' && ok "HTTP/80 transparent allow" || bad "HTTP/80 transparent"

note "case 6: HTTP 80 deny DELETE /v1/echo"
CODE=$(curl -sS --max-time 8 -o "$WORK/run/h.body" -w '%{http_code}' --resolve api.example.test:80:$IP -X DELETE http://api.example.test/v1/echo 2>&1)
echo "code=$CODE body=$(cat "$WORK/run/h.body" 2>/dev/null)"
[ "$CODE" = "403" ] && ok "HTTP/80 deny 403" || bad "HTTP/80 deny expected 403 got $CODE"

note "case 7: TLS leaf cert is minted for SNI and chains to workload root"
echo | openssl s_client -connect $IP:443 -servername api.example.test -CAfile "$WORK/pki/workload-root.crt" -verify_return_error 2>/dev/null | grep -E 'subject=|Verify return code' | head -3

note "gateway audit tail"
tail -8 "$WORK/trans-gateway.log"
echo "=== RESULT: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
