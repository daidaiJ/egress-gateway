#!/usr/bin/env python3
"""Latency/throughput comparison inside the PoC container.

Compares direct upstream TLS against the full Aegress PoC path
(iptables REDIRECT -> redirector -> TLS tunnel + PROXY v2/TLV -> gateway MITM ->
policy -> credential injection -> upstream TLS).
"""
import argparse
import http.client
import socket
import ssl
import statistics
import threading
import time


class _RawHTTPSConnection(http.client.HTTPConnection):
    def __init__(self, host, port, tls_sock, timeout):
        super().__init__(host, port, timeout=timeout)
        self._tls_sock = tls_sock

    def connect(self):
        self.sock = self._tls_sock


def run_case(host, port, sni, cafile, path, requests_per_conn, concurrency, method="GET", body=None, headers=None):
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.set_alpn_protocols(["http/1.1"])
    latencies = []
    errors = []

    def worker():
        local = []
        try:
            raw = socket.create_connection((host, port), timeout=10)
            tls = ctx.wrap_socket(raw, server_hostname=sni)
            conn = _RawHTTPSConnection(host, port, tls, timeout=10)
            for _ in range(requests_per_conn):
                t0 = time.perf_counter()
                conn.request(method, path, body=body, headers={"Host": sni, **(headers or {})})
                resp = conn.getresponse()
                resp.read()
                t1 = time.perf_counter()
                if resp.status >= 500:
                    errors.append(f"status {resp.status}")
                local.append((t1 - t0) * 1000)
            conn.close()
        except Exception as exc:  # noqa: BLE001
            errors.append(repr(exc))
        latencies.extend(local)

    threads = [threading.Thread(target=worker) for _ in range(concurrency)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.perf_counter() - t0
    total = requests_per_conn * concurrency
    latencies.sort()
    if not latencies:
        return {"error": errors[0] if errors else "no responses"}
    p50 = statistics.median(latencies)
    p99 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.99))]
    return {
        "requests": total,
        "errors": len(errors),
        "elapsed_s": round(elapsed, 2),
        "rps": round(total / elapsed, 1),
        "p50_ms": round(p50, 2),
        "p99_ms": round(p99, 2),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="172.17.0.4")
    ap.add_argument("--direct-port", type=int, default=8443)
    ap.add_argument("--gateway-port", type=int, default=443)
    ap.add_argument("--direct-ca", required=True)
    ap.add_argument("--gateway-ca", required=True)
    ap.add_argument("--sni", default="api.example.test")
    ap.add_argument("--requests", type=int, default=200)
    ap.add_argument("--concurrency", type=int, default=8)
    args = ap.parse_args()

    # Warm up both paths so leaf certs and upstream pools exist before timing.
    run_case(args.host, args.direct_port, args.sni, args.direct_ca, "/health", 1, 1)
    run_case(args.host, args.gateway_port, args.sni, args.gateway_ca, "/health", 1, 1)
    print(f"direct upstream (TLS port {args.direct_port}, no proxy), concurrency={args.concurrency}, requests/conn={args.requests}")
    print(run_case(args.host, args.direct_port, args.sni, args.direct_ca, "/health", args.requests, args.concurrency))
    print("through mini-gateway (REDIRECT + PROXY v2/TLV + MITM + policy + credential injection)")
    print(run_case(args.host, args.gateway_port, args.sni, args.gateway_ca, "/health", args.requests, args.concurrency))


if __name__ == "__main__":
    main()
