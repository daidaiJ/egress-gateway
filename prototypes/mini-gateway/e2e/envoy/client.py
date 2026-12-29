import socket, ssl, struct, sys

SIG = b"\r\n\r\n\x00\r\nQUIT\n"

def proxy_header(token=b"fake-jwt-token"):
    tlv = bytes([0xE0]) + struct.pack("!H", len(token)) + token
    addr = socket.inet_aton("10.0.0.5") + socket.inet_aton("10.0.0.9") + struct.pack("!HH", 40000, 443)
    payload = addr + tlv
    return SIG + bytes([0x21, 0x11]) + struct.pack("!H", len(payload)) + payload

def recv_all(s):
    out = b""
    try:
        while True:
            d = s.recv(4096)
            if not d: break
            out += d
    except Exception as e:
        return out + ("ERR:" + str(e)).encode()
    return out

mode = sys.argv[1]
host = sys.argv[2]
port = int(sys.argv[3])
if mode == "raw":
    s = socket.create_connection((host, port), timeout=5)
    s.sendall(proxy_header() + b"GET /raw HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n")
    print(recv_all(s).decode(errors="replace")[:300])
    s.close()
elif mode == "proxy_then_tls":
    s = socket.create_connection((host, port), timeout=5)
    s.sendall(proxy_header())
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    tls = ctx.wrap_socket(s, server_hostname="aegress-gateway")
    tls.sendall(b"GET /tls HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n")
    print(recv_all(tls).decode(errors="replace")[:300])
    tls.close()
elif mode == "tls_then_proxy":
    s = socket.create_connection((host, port), timeout=5)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        tls = ctx.wrap_socket(s, server_hostname="aegress-gateway")
        tls.sendall(proxy_header() + b"GET /tls HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n")
        print(recv_all(tls).decode(errors="replace")[:300])
    except Exception as e:
        print("TLS-FAIL:", type(e).__name__, e)
