#!/usr/bin/env bash
# End-to-end validation of the mini-gateway prototype inside a single container.
# Topology mirrors the design: client -> iptables REDIRECT -> redirector -> TLS tunnel
# (PROXY v2 + TLV 0xE0 JWT) -> gateway (SNI preflight, MITM, L7 policy, CDI, upstream TLS).
set -u

WORK=${WORK:-/opt/aegress-poc}
cd "$WORK" || exit 1
BIN=$WORK/mini-gateway
LOG=$WORK/e2e.log
PASS=0
FAIL=0

note() { echo "=== $*" | tee -a "$LOG"; }
ok()   { PASS=$((PASS + 1)); echo "PASS: $*" | tee -a "$LOG"; }
bad()  { FAIL=$((FAIL + 1)); echo "FAIL: $*" | tee -a "$LOG"; }

cleanup() {
  [ -n "${RED_PID:-}" ] && kill "$RED_PID" 2>/dev/null
  [ -n "${GW_PID:-}" ] && kill "$GW_PID" 2>/dev/null
  [ -n "${UP_PID:-}" ] && kill "$UP_PID" 2>/dev/null
  wait 2>/dev/null
}
trap cleanup EXIT

: > "$LOG"
note "generate PKI"
$BIN pki --dir "$WORK/pki" || exit 1
cp "$WORK/policy.example.json" "$WORK/policy.json"

IP=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1)
if [ -z "$IP" ]; then echo 'no global IPv4 address found' >&2; exit 1; fi
note "container IP: $IP"

if ! id gwuser >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /sbin/nologin gwuser
  else
    adduser -S -D -H -s /sbin/nologin gwuser
  fi
fi
GW_UID=$(id -u gwuser)
GW_GID=$(id -g gwuser)
mkdir -p "$WORK/run" "$WORK/pki" && chown -R gwuser:gwuser "$WORK/run" "$WORK/pki" "$WORK/gateway.log" 2>/dev/null || true
chmod 777 "$WORK/run"
chmod -R a+rX "$WORK/pki"
chmod a+r "$WORK/policy.json"
chmod 755 "$BIN" 2>/dev/null || true
run_gw() { su -s /bin/sh gwuser -c "$1"; }

note "start upstream echo server on $IP:443 (uid gwuser excluded from REDIRECT)"
run_gw "$BIN echo-upstream --listen $IP:443 --cert $WORK/pki/upstream.crt --key $WORK/pki/upstream.key" \
  >"$WORK/upstream.log" 2>&1 &
UP_PID=$!

note "start gateway on 127.0.0.1:15080 (uid gwuser)"
run_gw "$BIN gateway --listen 127.0.0.1:15080 --serving-cert $WORK/pki/gateway-serving.crt --serving-key $WORK/pki/gateway-serving.key --mitm-cert $WORK/pki/gateway-mitm.crt --mitm-key $WORK/pki/gateway-mitm.key --jwks $WORK/pki/identity-jwks.json --issuer https://kubernetes.default.svc --audience aegress --policy $WORK/policy.json --upstream-ca $WORK/pki/public-ca.crt" \
  >"$WORK/gateway.log" 2>&1 &
GW_PID=$!

note "install iptables REDIRECT rules"
iptables -t nat -N AEGRESS_OUTPUT 2>/dev/null || iptables -t nat -F AEGRESS_OUTPUT
iptables -t nat -A AEGRESS_OUTPUT -m owner --uid-owner "$GW_UID" -j RETURN
iptables -t nat -A AEGRESS_OUTPUT -m mark --mark 1/1 -j RETURN
iptables -t nat -A AEGRESS_OUTPUT -d 127.0.0.0/8 -j RETURN
iptables -t nat -A AEGRESS_OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports 15001
iptables -t nat -C OUTPUT -p tcp -j AEGRESS_OUTPUT 2>/dev/null || iptables -t nat -A OUTPUT -p tcp -j AEGRESS_OUTPUT
iptables -t nat -L AEGRESS_OUTPUT -n | tee -a "$LOG"

note "mint identity tokens"
$BIN mint-token --key "$WORK/pki/identity.key" --namespace team-a --sa research-agent --audience aegress --ttl 30m > "$WORK/run/token-valid"
$BIN mint-token --key "$WORK/pki/identity.key" --namespace team-a --sa research-agent --audience wrong-aud --ttl 30m > "$WORK/run/token-bad-aud"
$BIN mint-token --key "$WORK/pki/identity.key" --namespace team-b --sa other --audience aegress --ttl 30m > "$WORK/run/token-no-policy"
$BIN mint-token --key "$WORK/pki/identity.key" --namespace team-a --sa research-agent --audience aegress --ttl -1s > "$WORK/run/token-expired"

start_redirector() {
  local token_file=$1
  [ -n "${RED_PID:-}" ] && kill "$RED_PID" 2>/dev/null && wait "$RED_PID" 2>/dev/null
  "$BIN" redirector \
    --listen 127.0.0.1:15001 \
    --gateway-addr 127.0.0.1:15080 \
    --gateway-server-name aegress-gateway.aegress-system.svc \
    --ca "$WORK/pki/control-ca.crt" \
    --token-file "$token_file" --mark 1 \
    >"$WORK/redirector.log" 2>&1 &
  RED_PID=$!
  sleep 0.3
}

start_redirector "$WORK/run/token-valid"
sleep 0.5
ss -lntp 2>/dev/null | tee -a "$LOG" || netstat -lntp 2>/dev/null | tee -a "$LOG"

CURL="curl -sS --max-time 10 --cacert $WORK/pki/workload-root.crt"

note "case 1: allowed POST + overwrite credential injection"
OUT=$($CURL --resolve api.example.test:443:$IP -X POST -H 'Authorization: Bearer FAKE-CLIENT-VALUE' -d '{"hello":"world"}' https://api.example.test/v1/echo 2>&1)
echo "resp: $OUT" | tee -a "$LOG"
if echo "$OUT" | grep -q '"auth":"Bearer REAL-OPENAI-TOKEN"' && ! echo "$OUT" | grep -q 'FAKE-CLIENT-VALUE'; then
  ok "overwrite injection replaced client Authorization"
else
  bad "overwrite injection"
fi

note "case 2: health allow without credentials"
OUT=$($CURL --resolve api.example.test:443:$IP https://api.example.test/health 2>&1)
echo "resp: $OUT" | tee -a "$LOG"
echo "$OUT" | grep -q '"path":"/health"' && ok "health endpoint allowed" || bad "health endpoint"

note "case 3: default deny on method not allowed"
CODE=$($CURL -o "$WORK/run/c3.body" -w '%{http_code}' --resolve api.example.test:443:$IP -X DELETE https://api.example.test/v1/echo 2>&1)
echo "code=$CODE body=$(cat "$WORK/run/c3.body" 2>/dev/null)" | tee -a "$LOG"
[ "$CODE" = "403" ] && ok "DELETE /v1/echo denied 403" || bad "expected 403 got $CODE"

note "case 4: host-level deny -> TLS preflight rejection"
$CURL --resolve blocked.example.test:443:$IP https://blocked.example.test/health >"$WORK/run/c4.body" 2>"$WORK/run/c4.err"
RC=$?
echo "rc=$RC err=$(cat "$WORK/run/c4.err")" | tee -a "$LOG"
[ $RC -ne 0 ] && grep -q tls_preflight_denied "$WORK/gateway.log" && ok "blocked host rejected at TLS preflight" || bad "preflight deny"

note "case 5: placeholder credential injection (matched and unmatched)"
OUT=$($CURL --resolve api2.example.test:443:$IP -H 'X-Api-Key: aegress:api2' https://api2.example.test/v1/thing 2>&1)
echo "resp: $OUT" | tee -a "$LOG"
echo "$OUT" | grep -q '"x_api":"REAL-API2-KEY"' && ok "placeholder replaced" || bad "placeholder replace"
OUT=$($CURL --resolve api2.example.test:443:$IP https://api2.example.test/v1/thing 2>&1)
echo "resp: $OUT" | tee -a "$LOG"
echo "$OUT" | grep -q '"x_api":""' && ok "unmatched placeholder forwards without secret" || bad "placeholder unmatched"

note "case 6: Host/SNI mismatch rejected"
CODE=$($CURL -o "$WORK/run/c6.body" -w '%{http_code}' --resolve api.example.test:443:$IP -H 'Host: api2.example.test' https://api.example.test/v1/echo 2>&1)
echo "code=$CODE body=$(cat "$WORK/run/c6.body" 2>/dev/null)" | tee -a "$LOG"
[ "$CODE" = "403" ] && grep -q host_sni_mismatch "$WORK/run/c6.body" && ok "Host/SNI mismatch rejected" || bad "Host/SNI mismatch expected 403 got $CODE"

note "case 7: path traversal rejected"
CODE=$($CURL --path-as-is -o "$WORK/run/c7.body" -w '%{http_code}' --resolve api.example.test:443:$IP https://api.example.test/v1/../v1/echo 2>&1)
echo "code=$CODE body=$(cat "$WORK/run/c7.body" 2>/dev/null)" | tee -a "$LOG"
[ "$CODE" = "400" ] && ok "path traversal rejected" || bad "path traversal expected 400 got $CODE"

note "case 8: metadata IP blocked (SSRF)"
ip addr add 169.254.169.254/32 dev lo 2>/dev/null || true
$CURL -k https://169.254.169.254/latest/meta-data/ >"$WORK/run/c8.body" 2>"$WORK/run/c8.err"
RC=$?
echo "rc=$RC err=$(cat "$WORK/run/c8.err")" | tee -a "$LOG"
[ $RC -ne 0 ] && grep -q destination_blocked "$WORK/gateway.log" && ok "destination_blocked for 169.254.169.254" || bad "metadata IP block"

note "case 9: HTTP/2 over MITM"
OUT=$($CURL --http2 --resolve api.example.test:443:$IP -X POST -d '{}' -w '\nHTTP_VERSION=%{http_version}' https://api.example.test/v1/echo 2>&1)
echo "resp: $OUT" | tee -a "$LOG"
echo "$OUT" | grep -q '"auth":"Bearer REAL-OPENAI-TOKEN"' && echo "$OUT" | grep -q 'HTTP_VERSION=2' && ok "HTTP/2 request OK (negotiated h2)" || bad "HTTP/2 request"

note "case 10: SSE streaming endpoint"
OUT=$($CURL -N --resolve api.example.test:443:$IP -X POST -d '{}' https://api.example.test/v1/stream 2>&1)
echo "resp lines: $(echo "$OUT" | grep -c 'event: tick')" | tee -a "$LOG"
[ "$(echo "$OUT" | grep -c 'data:')" = "5" ] && ok "SSE streamed 5 events" || bad "SSE stream"

note "case 11: invalid identity tokens fail closed"
for t in token-expired token-bad-aud; do
  start_redirector "$WORK/run/$t"
  OUT=$($CURL --resolve api.example.test:443:$IP https://api.example.test/health 2>&1)
  RC=$?
  echo "$t rc=$RC" | tee -a "$LOG"
  [ $RC -ne 0 ] && ok "$t rejected" || bad "$t should be rejected: $OUT"
done

note "case 12: identity without policy denied"
start_redirector "$WORK/run/token-no-policy"
$CURL --resolve api.example.test:443:$IP https://api.example.test/health >/dev/null 2>&1
RC=$?
[ $RC -ne 0 ] && ok "identity with no policy denied" || bad "no-policy identity should fail"

note "gateway audit summary"
grep -c '"event"' "$WORK/gateway.log" | tee -a "$LOG" || true
cat "$WORK/gateway.log" >> "$LOG" 2>/dev/null || true
# gateway writes audit to stdout
cp "$WORK/gateway.log" "$LOG" 2>/dev/null || true

echo "=== RESULT: PASS=$PASS FAIL=$FAIL" | tee -a "$LOG"
[ "$FAIL" -eq 0 ]
