#!/usr/bin/env bash
# Starts the PoC in the same topology as run-e2e.sh and benchmarks direct vs proxied requests.
set -u
WORK=${WORK:-/tmp/bench}
BIN=${BIN:-$WORK/mini-gateway}
cd "$WORK" || exit 1
IP=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1)
[ -z "$IP" ] && { echo "no global IPv4"; exit 1; }
$BIN pki --dir "$WORK/pki" || exit 1
cp "$WORK/policy.example.json" "$WORK/policy.json"

if ! id gwuser >/dev/null 2>&1; then
  (useradd --system --no-create-home --shell /sbin/nologin gwuser 2>/dev/null || adduser -S -D -H -s /sbin/nologin gwuser 2>/dev/null)
fi
GW_UID=$(id -u gwuser)
mkdir -p "$WORK/run"
chmod 777 "$WORK/run"
chmod -R a+rX "$WORK/pki"
chmod a+r "$WORK/policy.json"
chmod 755 "$BIN"

su -s /bin/sh gwuser -c "$BIN echo-upstream --listen $IP:443 --cert $WORK/pki/upstream.crt --key $WORK/pki/upstream.key" >"$WORK/bench-upstream.log" 2>&1 &
UP_PID=$!
# A second listener on 8443 is not matched by the REDIRECT rule (dport 443 only) and serves as the direct baseline.
su -s /bin/sh gwuser -c "$BIN echo-upstream --listen $IP:8443 --cert $WORK/pki/upstream.crt --key $WORK/pki/upstream.key" >"$WORK/bench-upstream-direct.log" 2>&1 &
UP2_PID=$!
su -s /bin/sh gwuser -c "$BIN gateway --listen 127.0.0.1:15080 --serving-cert $WORK/pki/gateway-serving.crt --serving-key $WORK/pki/gateway-serving.key --mitm-cert $WORK/pki/gateway-mitm.crt --mitm-key $WORK/pki/gateway-mitm.key --jwks $WORK/pki/identity-jwks.json --issuer https://kubernetes.default.svc --audience aegress --policy $WORK/policy.json --upstream-ca $WORK/pki/public-ca.crt" >"$WORK/bench-gateway.log" 2>&1 &
GW_PID=$!

iptables -t nat -N AEGRESS_OUTPUT 2>/dev/null || iptables -t nat -F AEGRESS_OUTPUT
iptables -t nat -A AEGRESS_OUTPUT -m owner --uid-owner "$GW_UID" -j RETURN
iptables -t nat -A AEGRESS_OUTPUT -m mark --mark 1/1 -j RETURN
iptables -t nat -A AEGRESS_OUTPUT -d 127.0.0.0/8 -j RETURN
iptables -t nat -A AEGRESS_OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports 15001
iptables -t nat -C OUTPUT -p tcp -j AEGRESS_OUTPUT 2>/dev/null || iptables -t nat -A OUTPUT -p tcp -j AEGRESS_OUTPUT

$BIN mint-token --key "$WORK/pki/identity.key" --namespace team-a --sa research-agent --audience aegress --ttl 30m > "$WORK/run/token"
"$BIN" redirector --listen 127.0.0.1:15001 --gateway-addr 127.0.0.1:15080 --gateway-server-name aegress-gateway.aegress-system.svc --ca "$WORK/pki/control-ca.crt" --token-file "$WORK/run/token" --mark 1 >"$WORK/bench-redirector.log" 2>&1 &
RED_PID=$!
sleep 0.5

echo "=== process footprint after startup ==="
for d in /proc/[0-9]*; do
  c=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null) || continue
  case "$c" in *mini-gateway*) echo "pid=${d#/proc/} rss=$(awk '/VmRSS/{print $2" "$3}' "$d/status" 2>/dev/null) cmd=$c" ;; esac
done
echo "gateway binary size: $(stat -c %s "$BIN") bytes"

echo "=== benchmark: concurrency 1 / 50 requests ==="
python3 "$WORK/bench.py" --host "$IP" --direct-ca "$WORK/pki/public-ca.crt" --gateway-ca "$WORK/pki/workload-root.crt" --requests 50 --concurrency 1
echo "=== benchmark: concurrency 8 / 100 requests each ==="
python3 "$WORK/bench.py" --host "$IP" --direct-ca "$WORK/pki/public-ca.crt" --gateway-ca "$WORK/pki/workload-root.crt" --requests 100 --concurrency 8

kill $RED_PID $GW_PID $UP_PID $UP2_PID 2>/dev/null
wait 2>/dev/null
