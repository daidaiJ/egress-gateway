#!/usr/bin/env bash
# Validates node-local multi-replica HA:
#   two gateway instances (15080 primary, 15081 secondary); redirector configured with
#   a comma-separated endpoint list fails over when the primary is killed.
set -u
WORK=${WORK:-/tmp/run}
BIN=${BIN:-$WORK/mini-gateway}
PASS=0
FAIL=0
note() { echo "=== $*"; }
ok()   { PASS=$((PASS + 1)); echo "PASS: $*"; }
bad()  { FAIL=$((FAIL + 1)); echo "FAIL: $*"; }

cleanup() {
  for p in ${RED_PID:-} ${GW1_PID:-} ${GW2_PID:-} ${UP_PID:-}; do kill "$p" 2>/dev/null; done
  for p in ${RED_PID:-} ${GW1_PID:-} ${GW2_PID:-} ${UP_PID:-}; do wait "$p" 2>/dev/null; done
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

note "start upstream :443 and two gateways :15080/:15081"
su -s /bin/sh gwuser -c "$BIN echo-upstream --listen $IP:443 --cert $WORK/pki/upstream.crt --key $WORK/pki/upstream.key" >"$WORK/ha-upstream.log" 2>&1 &
UP_PID=$!
start_gw() { # $1=port $2=logfile
  su -s /bin/sh gwuser -c "$BIN gateway --listen 127.0.0.1:$1 --serving-cert $WORK/pki/gateway-serving.crt --serving-key $WORK/pki/gateway-serving.key --mitm-cert $WORK/pki/gateway-mitm.crt --mitm-key $WORK/pki/gateway-mitm.key --jwks $WORK/pki/identity-jwks.json --issuer https://kubernetes.default.svc --audience aegress --policy $WORK/policy.json --upstream-ca $WORK/pki/public-ca.crt" >"$2" 2>&1 &
  echo $!
}
GW1_PID=$(start_gw 15080 "$WORK/ha-gw1.log")
GW2_PID=$(start_gw 15081 "$WORK/ha-gw2.log")

iptables -t nat -N AEGRESS_OUTPUT 2>/dev/null || iptables -t nat -F AEGRESS_OUTPUT
iptables -t nat -A AEGRESS_OUTPUT -m owner --uid-owner "$GW_UID" -j RETURN
iptables -t nat -A AEGRESS_OUTPUT -m mark --mark 1/1 -j RETURN
iptables -t nat -A AEGRESS_OUTPUT -d 127.0.0.0/8 -j RETURN
iptables -t nat -A AEGRESS_OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports 15001
iptables -t nat -C OUTPUT -p tcp -j AEGRESS_OUTPUT 2>/dev/null || iptables -t nat -A OUTPUT -p tcp -j AEGRESS_OUTPUT

$BIN mint-token --key "$WORK/pki/identity.key" --namespace team-a --sa research-agent --audience aegress --ttl 30m > "$WORK/run/token"

note "start redirector with primary+secondary endpoints"
"$BIN" redirector --listen 127.0.0.1:15001 \
  --gateway-addr 127.0.0.1:15080,127.0.0.1:15081 \
  --gateway-server-name aegress-gateway.aegress-system.svc \
  --ca "$WORK/pki/control-ca.crt" --token-file "$WORK/run/token" --mark 1 >"$WORK/ha-redirector.log" 2>&1 &
RED_PID=$!
sleep 0.6
CURL="curl -sS --max-time 8 --cacert $WORK/pki/workload-root.crt --resolve api.example.test:443:$IP"

note "case 1: request while both gateways are up (should hit primary)"
OUT=$($CURL https://api.example.test/health 2>&1)
echo "resp: $OUT"
echo "$OUT" | grep -q '"path":"/health"' && ok "primary serves request" || bad "primary request"

note "case 2: kill primary, new connection should fail over to secondary"
kill "$GW1_PID" 2>/dev/null; wait "$GW1_PID" 2>/dev/null; GW1_PID=""
sleep 0.3
OUT=$($CURL https://api.example.test/health 2>&1)
echo "resp: $OUT"
echo "$OUT" | grep -q '"path":"/health"' && ok "failover to secondary succeeds" || bad "failover request: $OUT"
grep -q '"event":"http_request"' "$WORK/ha-gw2.log" && ok "secondary handled the request" || bad "secondary log missing"

note "case 3: bring primary back, request should be served by primary again"
GW1_PID=$(start_gw 15080 "$WORK/ha-gw1b.log")
sleep 0.5
OUT=$($CURL https://api.example.test/health 2>&1)
echo "resp: $OUT"
echo "$OUT" | grep -q '"path":"/health"' && ok "recovered primary serves request" || bad "recovered primary request"

note "case 4: both gateways down -> fail-closed, no direct connection"
kill "$GW1_PID" "$GW2_PID" 2>/dev/null; wait "$GW1_PID" "$GW2_PID" 2>/dev/null; GW1_PID=""; GW2_PID=""
OUT=$($CURL https://api.example.test/health 2>&1); RC=$?
echo "rc=$RC out=$OUT"
[ $RC -ne 0 ] && ok "no gateway -> fail-closed" || bad "should fail when all gateways are down"

echo "=== RESULT: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
