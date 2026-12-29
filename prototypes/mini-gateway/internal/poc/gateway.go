package poc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type GatewayConfig struct {
	ListenAddr          string
	ServingCertFile     string
	ServingKeyFile      string
	MITMCertFile        string
	MITMKeyFile         string
	JWKSFile            string
	Issuer              string
	Audience            string
	PolicyFile          string
	UpstreamCAFile      string
	AuditLog            io.Writer
	HandshakeTimeout    time.Duration
	Mode                string
	TransparentIdentity string // namespace/serviceAccount for transparent mode
	TLSListenAddr       string // transparent mode: TLS(443) listener, default ListenAddr
	HTTPListenAddr      string // transparent mode: HTTP(80) listener
}

type Gateway struct {
	cfg      GatewayConfig
	verifier *Verifier
	issuer   *Issuer
	certs    *CertCache
	policy   *Config
	upstream *x509.CertPool
	audit    *AuditLogger
	serving  tls.Certificate

	transports sync.Map
	metrics    gatewayMetrics

	mode     string
	identity *Identity
}

type gatewayMetrics struct {
	accepted        atomic.Int64
	identityInvalid atomic.Int64
	preflightDenied atomic.Int64
	requests        atomic.Int64
	denied          atomic.Int64
	credentialFail  atomic.Int64
	upstreamErrors  atomic.Int64
}

type connMeta struct {
	identity *Identity
	origDst  net.TCPAddr
	sni      string
	clientIP net.IP
}

func NewGateway(cfg GatewayConfig) (*Gateway, error) {
	serving, err := LoadTLSCert(cfg.ServingCertFile, cfg.ServingKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load serving cert: %w", err)
	}
	mitmIssuer, err := LoadIssuer(cfg.MITMCertFile, cfg.MITMKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load mitm issuer: %w", err)
	}
	jwks, err := os.ReadFile(cfg.JWKSFile)
	if err != nil {
		return nil, err
	}
	verifier, err := NewVerifier(cfg.Issuer, cfg.Audience, jwks)
	if err != nil {
		return nil, err
	}
	policy, err := LoadConfig(cfg.PolicyFile)
	if err != nil {
		return nil, err
	}
	upstreamCA, err := LoadCAPool(cfg.UpstreamCAFile)
	if err != nil {
		return nil, err
	}
	if cfg.AuditLog == nil {
		cfg.AuditLog = os.Stdout
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	mode := cfg.Mode
	if mode == "" {
		mode = "tunnel"
	}
	if mode != "tunnel" && mode != "transparent" {
		return nil, fmt.Errorf("unsupported mode %q", mode)
	}
	var transparentIdentity *Identity
	if mode == "transparent" {
		parts := strings.SplitN(cfg.TransparentIdentity, "/", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return nil, fmt.Errorf("transparent mode requires --transparent-identity namespace/serviceaccount")
		}
		transparentIdentity = &Identity{
			Namespace:      parts[0],
			ServiceAccount: parts[1],
			Subject:        "system:serviceaccount:" + parts[0] + ":" + parts[1],
			Issuer:         cfg.Issuer,
		}
	}
	return &Gateway{
		cfg:      cfg,
		verifier: verifier,
		issuer:   mitmIssuer,
		certs:    NewCertCache(mitmIssuer, time.Hour, 4096),
		policy:   policy,
		upstream: upstreamCA,
		audit:    NewAuditLogger(cfg.AuditLog),
		serving:  serving,
		mode:     mode,
		identity: transparentIdentity,
	}, nil
}

func (g *Gateway) Serve(ctx context.Context) error {
	if g.mode == "transparent" {
		tlsAddr := g.cfg.TLSListenAddr
		if tlsAddr == "" {
			tlsAddr = g.cfg.ListenAddr
		}
		httpAddr := g.cfg.HTTPListenAddr
		if httpAddr == "" {
			httpAddr = tlsAddr
		}
		errCh := make(chan error, 2)
		go func() { errCh <- g.serveTransparentListener(ctx, tlsAddr, true) }()
		if httpAddr != tlsAddr {
			go func() { errCh <- g.serveTransparentListener(ctx, httpAddr, false) }()
		} else {
			// Same listener handles both 443 (TLS) and 80 (plain) based on SO_ORIGINAL_DST.
		}
		<-ctx.Done()
		return <-errCh
	}
	ln, err := net.Listen("tcp", g.cfg.ListenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		g.metrics.accepted.Add(1)
		go g.handle(ctx, raw)
	}
}

// serveTransparentListener accepts connections redirected by iptables.
// When tlsOnly is true the listener is the TLS(443) port; false is plain HTTP(80).
// If both ports use the same listener, origDst port selects the path.
func (g *Gateway) serveTransparentListener(ctx context.Context, addr string, tlsOnly bool) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		g.metrics.accepted.Add(1)
		go g.handleTransparent(ctx, raw, tlsOnly)
	}
}

func (g *Gateway) handle(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(g.cfg.HandshakeTimeout))

	servingCfg := &tls.Config{
		Certificates: []tls.Certificate{g.serving},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
	outer := tls.Server(raw, servingCfg)
	if err := outer.HandshakeContext(ctx); err != nil {
		return
	}

	info, err := ReadProxyV2(outer)
	if err != nil {
		g.audit.Log(AuditEvent{Event: "proxy_header_invalid", Reason: err.Error()})
		return
	}
	token := string(info.TLVs[TLVIdentity])
	identity, err := g.verifier.Verify(token)
	if err != nil {
		g.metrics.identityInvalid.Add(1)
		g.audit.Log(AuditEvent{Event: "identity_invalid", OrigDst: info.Dst.String(), Reason: err.Error()})
		return
	}
	if isProtectedDst(info.Dst) {
		g.audit.Log(AuditEvent{Event: "destination_blocked", Subject: identity.Subject, OrigDst: info.Dst.String()})
		return
	}

	sni, prefix, err := PeekClientHello(outer)
	if err != nil {
		g.audit.Log(AuditEvent{Event: "tls_clienthello_invalid", Subject: identity.Subject, Reason: err.Error()})
		return
	}
	identityKey := identity.Namespace + "/" + identity.ServiceAccount
	hostForPolicy := sni
	if hostForPolicy == "" {
		hostForPolicy = info.Dst.IP.String()
	}
	if !g.policy.PreflightAllowHost(identityKey, hostForPolicy) {
		g.metrics.preflightDenied.Add(1)
		g.audit.Log(AuditEvent{Event: "tls_preflight_denied", Subject: identity.Subject, SNI: sni, OrigDst: info.Dst.String(), Decision: "deny"})
		return
	}

	innerCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := chi.ServerName
			if host == "" {
				host = info.Dst.IP.String()
			}
			cert, err := g.certs.Get(host)
			if err != nil {
				return nil, err
			}
			return &cert, nil
		},
	}
	inner := tls.Server(&prefixConn{Conn: outer, prefix: prefix}, innerCfg)
	_ = outer.SetDeadline(time.Time{})

	meta := &connMeta{identity: identity, origDst: info.Dst, sni: sni}
	sl := &singleConnListener{conn: inner, done: make(chan struct{})}
	srv := g.newHTTPServer(meta, sl)
	// Serve holds the connection until the client closes it; ConnState unblocks Accept.
	_ = srv.Serve(sl)
}

func (g *Gateway) newHTTPServer(meta *connMeta, sl *singleConnListener) *http.Server {
	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)
	return &http.Server{
		Protocols:         protos,
		ReadHeaderTimeout: 15 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connMetaKey{}, meta)
		},
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				_ = sl.Close()
			}
		},
		Handler:  http.HandlerFunc(g.handleRequest),
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

type connMetaKey struct{}

// singleConnListener hands a single pre-handshaked connection to http.Server.
type singleConnListener struct {
	conn  net.Conn
	taken atomic.Bool
	done  chan struct{}
	once  sync.Once
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.taken.CompareAndSwap(false, true) {
		return l.conn, nil
	}
	<-l.done
	return nil, io.EOF
}

func (l *singleConnListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

func isProtectedDst(dst net.TCPAddr) bool {
	ip := dst.IP
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	return dst.Port <= 0 || dst.Port > 65535
}

func canonicalHost(hostport string) (string, string, error) {
	if hostport == "" {
		return "", "", errors.New("empty host")
	}
	host := hostport
	port := ""
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host, port = h, p
	} else if strings.Contains(hostport, ":") && strings.Count(hostport, ":") == 1 {
		return "", "", errors.New("malformed host")
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || strings.ContainsAny(host, " \t\r\n/\\@") {
		return "", "", errors.New("invalid host")
	}
	return host, port, nil
}

func (g *Gateway) handleRequest(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	meta, _ := r.Context().Value(connMetaKey{}).(*connMeta)
	if meta == nil {
		http.Error(w, "missing connection metadata", http.StatusInternalServerError)
		return
	}
	g.metrics.requests.Add(1)
	subject := ""
	if meta.identity != nil {
		subject = meta.identity.Subject
	}
	ev := AuditEvent{
		Event:   "http_request",
		Subject: subject,
		OrigDst: meta.origDst.String(),
		SNI:     meta.sni,
		Method:  r.Method,
	}

	host, port, err := canonicalHost(r.Host)
	if err != nil {
		g.writeDeny(w, &ev, http.StatusBadRequest, "bad_host", "bad_host", start, 0)
		return
	}
	// Target binding: Host must match the SNI that was validated at TLS layer.
	if meta.sni != "" && !strings.EqualFold(host, strings.TrimSuffix(meta.sni, ".")) {
		g.writeDeny(w, &ev, http.StatusForbidden, "host_sni_mismatch", "host_sni_mismatch", start, 0)
		return
	}
	if meta.origDst.Port == 80 && host == "" {
		g.writeDeny(w, &ev, http.StatusBadRequest, "bad_host", "bad_host", start, 0)
		return
	}
	rawPath := r.URL.EscapedPath()
	if rawPath == "" {
		rawPath = "/"
	}
	canonPath, err := CanonicalPath(r.URL.Path, rawPath)
	if err != nil {
		g.writeDeny(w, &ev, http.StatusBadRequest, "bad_path", "bad_path", start, 0)
		return
	}
	ev.Host = host
	ev.Path = canonPath

	if meta.identity == nil {
		g.writeDeny(w, &ev, http.StatusForbidden, "identity_missing", "identity_missing", start, 0)
		return
	}
	identityKey := meta.identity.Namespace + "/" + meta.identity.ServiceAccount
	req := Request{Host: host, Path: canonPath, Method: strings.ToUpper(r.Method)}
	decision := g.policy.Evaluate(identityKey, req)
	ev.Rule = decision.Rule
	if decision.Effect != "allow" {
		g.metrics.denied.Add(1)
		g.writeDeny(w, &ev, http.StatusForbidden, decision.Reason, decision.Rule, start, 0)
		return
	}
	ev.Decision = "allow"
	ev.Reason = decision.Reason

	// Build upstream request headers, stripping hop-by-hop and client-supplied auth internals.
	outHeaders := make(http.Header, len(r.Header)+2)
	for k, vv := range r.Header {
		if isHopByHop(k) || strings.HasPrefix(strings.ToLower(k), "x-aegress-") {
			continue
		}
		if strings.EqualFold(k, "Authorization") {
			// Overwrite mode: always remove client-supplied value before injection.
			hasOverwrite := false
			for _, name := range decision.Credentials {
				cred := g.policy.Credentials[name]
				if strings.EqualFold(cred.Header, k) && (cred.Mode == "" || cred.Mode == "overwrite") {
					hasOverwrite = true
				}
			}
			if hasOverwrite {
				continue
			}
		}
		outHeaders[k] = append([]string(nil), vv...)
	}
	for _, name := range decision.Credentials {
		cred, ok := g.policy.Credentials[name]
		if !ok {
			g.metrics.credentialFail.Add(1)
			g.writeDeny(w, &ev, http.StatusServiceUnavailable, "credential_unavailable", decision.Rule, start, 0)
			return
		}
		ev.Credential = appendName(ev.Credential, name)
		if cred.Mode == "placeholder" {
			if r.Header.Get(cred.Header) != cred.Prefix+cred.Placeholder {
				continue
			}
		}
		outHeaders.Del(cred.Header)
		outHeaders.Set(cred.Header, cred.Prefix+cred.Value)
	}

	upstreamHost := host
	if port != "" && port != "443" && port != "80" {
		upstreamHost = net.JoinHostPort(host, port)
	}
	outURL := *r.URL
	if meta.origDst.Port == 80 {
		outURL.Scheme = "http"
	} else {
		outURL.Scheme = "https"
	}
	outURL.Host = upstreamHost
	// Avoid using client Host header for dialing; transport dials the fixed node-local
	// upstream address, while Host/TLS SNI are preserved from the validated host.
	_ = upstreamHost
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), r.Body)
	if err != nil {
		g.writeDeny(w, &ev, http.StatusBadRequest, "bad_request", decision.Rule, start, 0)
		return
	}
	outReq.Header = outHeaders
	outReq.Host = upstreamHost
	outReq.ContentLength = r.ContentLength
	outReq.TransferEncoding = nil

	if len(r.TransferEncoding) > 0 {
		outReq.TransferEncoding = append([]string(nil), r.TransferEncoding...)
	}

	tr := g.transportFor(host, meta.origDst)
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		g.metrics.upstreamErrors.Add(1)
		g.audit.Log(AuditEvent{
			Event: "upstream_error", Subject: ev.Subject, Host: ev.Host, Path: ev.Path, Method: ev.Method,
			Decision: "allow", Rule: ev.Rule, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		})
		g.writeDeny(w, &ev, http.StatusBadGateway, "upstream_error", decision.Rule, start, 0)
		return
	}
	defer resp.Body.Close()
	for k, vv := range resp.Header {
		if isHopByHop(k) {
			continue
		}
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	var written int64
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			wn, werr := w.Write(buf[:n])
			written += int64(wn)
			if flusher != nil {
				flusher.Flush()
			}
			if werr != nil {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	ev.Status = resp.StatusCode
	ev.Bytes = written
	ev.DurationMS = time.Since(start).Milliseconds()
	g.audit.Log(ev)
}

func appendName(existing, name string) string {
	if existing == "" {
		return name
	}
	return existing + "," + name
}

func (g *Gateway) writeDeny(w http.ResponseWriter, ev *AuditEvent, status int, reason, rule string, start time.Time, _ int) {
	ev.Decision = "deny"
	ev.Reason = reason
	ev.Rule = rule
	ev.Status = status
	ev.DurationMS = time.Since(start).Milliseconds()
	g.audit.Log(*ev)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": "forbidden", "reason": reason, "rule": rule})
}

func (g *Gateway) transportFor(host string, dst net.TCPAddr) *http.Transport {
	key := host + "|" + dst.String()
	if v, ok := g.transports.Load(key); ok {
		return v.(*http.Transport)
	}
	dialAddr := dst.String()
	if isProtectedDst(dst) {
		return &http.Transport{}
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if isProtectedDst(dst) {
				return nil, fmt.Errorf("upstream address %s is protected", dialAddr)
			}
			d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
			return d.DialContext(ctx, "tcp", dialAddr)
		},
		TLSClientConfig: &tls.Config{
			RootCAs:    g.upstream,
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		},
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true,
		DisableKeepAlives:   false,
		ForceAttemptHTTP2:   false,
	}
	actual, _ := g.transports.LoadOrStore(key, tr)
	return actual.(*http.Transport)
}

func isHopByHop(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailer", "transfer-encoding", "upgrade":
		return true
	}
	return false
}

// handleTransparent accepts a connection redirected by iptables REDIRECT to the
// node gateway (either the 443/TLS listener or the 80/HTTP listener). The target
// host is derived from SNI (443) or the HTTP Host header (80); SO_ORIGINAL_DST is
// intentionally not required.
func (g *Gateway) handleTransparent(ctx context.Context, raw net.Conn, tlsOnly bool) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(g.cfg.HandshakeTimeout))
	origDst := net.TCPAddr{Port: 443}
	if tlsOnly {
		origDst.Port = 443
	} else {
		origDst.Port = 80
	}
	if d, err := OriginalDst(raw); err == nil {
		origDst = d
	}
	src, _ := raw.RemoteAddr().(*net.TCPAddr)
	if src == nil {
		return
	}
	if isProtectedDst(net.TCPAddr{IP: src.IP, Port: 443}) && src.IP != nil && src.IP.IsLoopback() {
		// Local test clients are allowed; only destination addresses are restricted.
	}
	identity := g.identity
	if identity == nil {
		g.audit.Log(AuditEvent{Event: "identity_missing", OrigDst: origDst.String()})
		return
	}
	identityKey := identity.Namespace + "/" + identity.ServiceAccount

	if !tlsOnly || origDst.Port == 80 {
		meta := &connMeta{identity: identity, origDst: origDst, clientIP: src.IP}
		g.serveHTTP(raw, meta)
		return
	}

	sni, prefix, err := PeekClientHello(raw)
	if err != nil {
		g.audit.Log(AuditEvent{Event: "tls_clienthello_invalid", Subject: identity.Subject, OrigDst: origDst.String(), Reason: err.Error()})
		return
	}
	if sni == "" {
		g.audit.Log(AuditEvent{Event: "tls_preflight_denied", Subject: identity.Subject, SNI: sni, OrigDst: origDst.String(), Decision: "deny", Reason: "missing_sni"})
		g.metrics.preflightDenied.Add(1)
		return
	}
	if !g.policy.PreflightAllowHost(identityKey, sni) {
		g.metrics.preflightDenied.Add(1)
		g.audit.Log(AuditEvent{Event: "tls_preflight_denied", Subject: identity.Subject, SNI: sni, OrigDst: origDst.String(), Decision: "deny"})
		return
	}
	innerCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := chi.ServerName
			if host == "" {
				return nil, fmt.Errorf("missing sni")
			}
			cert, err := g.certs.Get(host)
			if err != nil {
				return nil, err
			}
			return &cert, nil
		},
	}
	inner := tls.Server(&prefixConn{Conn: raw, prefix: prefix}, innerCfg)
	_ = raw.SetDeadline(time.Time{})
	meta := &connMeta{identity: identity, origDst: origDst, sni: sni, clientIP: src.IP}
	g.serveHTTP(inner, meta)
}

func (g *Gateway) serveHTTP(conn net.Conn, meta *connMeta) {
	sl := &singleConnListener{conn: conn, done: make(chan struct{})}
	srv := g.newHTTPServer(meta, sl)
	_ = srv.Serve(sl)
}
