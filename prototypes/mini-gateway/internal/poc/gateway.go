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
	ListenAddr       string
	ServingCertFile  string
	ServingKeyFile   string
	MITMCertFile     string
	MITMKeyFile      string
	JWKSFile         string
	Issuer           string
	Audience         string
	PolicyFile       string
	UpstreamCAFile   string
	AuditLog         io.Writer
	HandshakeTimeout time.Duration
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
	return &Gateway{
		cfg:      cfg,
		verifier: verifier,
		issuer:   mitmIssuer,
		certs:    NewCertCache(mitmIssuer, time.Hour, 4096),
		policy:   policy,
		upstream: upstreamCA,
		audit:    NewAuditLogger(cfg.AuditLog),
		serving:  serving,
	}, nil
}

func (g *Gateway) Serve(ctx context.Context) error {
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
	ev := AuditEvent{
		Event:   "http_request",
		Subject: meta.identity.Subject,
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
	if port != "" && port != "443" {
		upstreamHost = net.JoinHostPort(host, port)
	}
	outURL := *r.URL
	outURL.Scheme = "https"
	outURL.Host = upstreamHost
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
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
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
