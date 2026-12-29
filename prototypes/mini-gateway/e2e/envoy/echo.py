import socketserver

class H(socketserver.StreamRequestHandler):
    def handle(self):
        data = self.rfile.read(1)
        # Read headers until blank line, then answer HTTP/1.1.
        buf = data
        while b"\r\n\r\n" not in buf:
            chunk = self.rfile.read(1)
            if not chunk:
                return
            buf += chunk
        body = b"envoy-echo-ok"
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)

socketserver.ThreadingTCPServer.allow_reuse_address = True
with socketserver.ThreadingTCPServer(("0.0.0.0", 19000), H) as s:
    s.serve_forever()
