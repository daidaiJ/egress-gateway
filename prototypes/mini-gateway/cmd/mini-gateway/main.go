package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"aegress.local/prototype/internal/poc"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: mini-gateway <gateway|redirector|pki|mint-token|echo-upstream> [flags]\n")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "gateway":
		err = runGateway(os.Args[2:])
	case "redirector":
		err = runRedirector(os.Args[2:])
	case "pki":
		err = runPKI(os.Args[2:])
	case "mint-token":
		err = runMintToken(os.Args[2:])
	case "echo-upstream":
		err = runEcho(os.Args[2:])
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func runGateway(args []string) error {
	fs := flag.NewFlagSet("gateway", flag.ExitOnError)
	listen := fs.String("listen", "0.0.0.0:15080", "gateway listen address")
	servingCert := fs.String("serving-cert", "/etc/aegress-poc/serving.crt", "")
	servingKey := fs.String("serving-key", "/etc/aegress-poc/serving.key", "")
	mitmCert := fs.String("mitm-cert", "/etc/aegress-poc/mitm.crt", "")
	mitmKey := fs.String("mitm-key", "/etc/aegress-poc/mitm.key", "")
	jwks := fs.String("jwks", "/etc/aegress-poc/identity-jwks.json", "")
	issuer := fs.String("issuer", "https://kubernetes.default.svc", "expected JWT issuer")
	audience := fs.String("audience", "aegress", "expected JWT audience")
	policy := fs.String("policy", "/etc/aegress-poc/policy.json", "")
	upCA := fs.String("upstream-ca", "/etc/aegress-poc/public-ca.crt", "")
	mode := fs.String("mode", "tunnel", "gateway mode: tunnel or transparent")
	transparentIdentity := fs.String("transparent-identity", "", "namespace/serviceAccount for transparent mode")
	tlsListen := fs.String("tls-listen", "", "transparent mode TLS(443) listen address (defaults to --listen)")
	httpListen := fs.String("http-listen", "", "transparent mode HTTP(80) listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	gw, err := poc.NewGateway(poc.GatewayConfig{
		ListenAddr:          *listen,
		ServingCertFile:     *servingCert,
		ServingKeyFile:      *servingKey,
		MITMCertFile:        *mitmCert,
		MITMKeyFile:         *mitmKey,
		JWKSFile:            *jwks,
		Issuer:              *issuer,
		Audience:            *audience,
		PolicyFile:          *policy,
		UpstreamCAFile:      *upCA,
		Mode:                *mode,
		TransparentIdentity: *transparentIdentity,
		TLSListenAddr:       *tlsListen,
		HTTPListenAddr:      *httpListen,
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "gateway listening on %s\n", *listen)
	return gw.Serve(ctx)
}

func runRedirector(args []string) error {
	fs := flag.NewFlagSet("redirector", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:15001", "in-pod REDIRECT listener")
	gwAddr := fs.String("gateway-addr", "127.0.0.1:15080", "gateway address(es), comma-separated for failover")
	serverName := fs.String("gateway-server-name", "aegress-gateway", "gateway TLS server name")
	caFile := fs.String("ca", "/etc/aegress-poc/control-ca.crt", "control CA for gateway server cert")
	tokenFile := fs.String("token-file", "/etc/aegress-poc/token", "identity token file")
	mark := fs.Int("mark", 0, "SO_MARK for outbound gateway dial (0 disables)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	caPool, err := poc.LoadCAPool(*caFile)
	if err != nil {
		return err
	}
	token, err := os.ReadFile(*tokenFile)
	if err != nil {
		return err
	}
	token = []byte(trimSpace(string(token)))
	var endpoints []string
	for _, e := range strings.Split(*gwAddr, ",") {
		if e = strings.TrimSpace(e); e != "" {
			endpoints = append(endpoints, e)
		}
	}
	if len(endpoints) == 0 {
		return fmt.Errorf("no gateway address configured")
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "redirector listening on %s -> %s\n", *listen, strings.Join(endpoints, ","))
	for {
		in, err := ln.Accept()
		if err != nil {
			return err
		}
		go handleRedirected(in, endpoints, *serverName, caPool, token, *mark)
	}
}

func trimSpace(s string) string {
	i, j := 0, len(s)
	for i < j && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t') {
		i++
	}
	for j > i && (s[j-1] == ' ' || s[j-1] == '\n' || s[j-1] == '\r' || s[j-1] == '\t') {
		j--
	}
	return s[i:j]
}

func handleRedirected(in net.Conn, endpoints []string, serverName string, caPool *x509.CertPool, token []byte, mark int) {
	defer in.Close()
	origDst, err := poc.OriginalDst(in)
	if err != nil {
		return
	}
	srcAddr, _ := in.RemoteAddr().(*net.TCPAddr)
	if srcAddr == nil {
		return
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if mark != 0 {
		if err := poc.SetMark(dialer, mark); err != nil {
			return
		}
	}
	var tlsConn *tls.Conn
	var lastErr error
	for _, gwAddr := range endpoints {
		raw, err := dialer.Dial("tcp", gwAddr)
		if err != nil {
			lastErr = err
			continue
		}
		tc := tls.Client(raw, &tls.Config{
			RootCAs:    caPool,
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
		})
		if err := tc.Handshake(); err != nil {
			_ = raw.Close()
			lastErr = err
			continue
		}
		tlsConn = tc
		break
	}
	if tlsConn == nil {
		if lastErr != nil {
			fmt.Fprintf(os.Stderr, "redirector: all gateway endpoints failed: %v\n", lastErr)
		}
		return
	}
	defer tlsConn.Close()
	if err := poc.WriteProxyV2(tlsConn, *srcAddr, origDst, []poc.TLV{{Type: poc.TLVIdentity, Value: token}}); err != nil {
		return
	}
	c2s := make(chan struct{})
	s2c := make(chan struct{})
	go func() {
		_, _ = io.Copy(tlsConn, in)
		if tc, ok := in.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		close(c2s)
	}()
	go func() {
		_, _ = io.Copy(in, tlsConn)
		_ = tlsConn.CloseWrite()
		close(s2c)
	}()
	select {
	case <-s2c:
		// Gateway closed its side: close the local socket so the client is not left hanging.
		_ = in.Close()
		<-c2s
	case <-c2s:
		<-s2c
	}
}

func runPKI(args []string) error {
	fs := flag.NewFlagSet("pki", flag.ExitOnError)
	dir := fs.String("dir", "/etc/aegress-poc", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return poc.GeneratePKI(*dir)
}

func runMintToken(args []string) error {
	fs := flag.NewFlagSet("mint-token", flag.ExitOnError)
	key := fs.String("key", "/etc/aegress-poc/identity.key", "identity signing key")
	issuer := fs.String("issuer", "https://kubernetes.default.svc", "issuer")
	namespace := fs.String("namespace", "team-a", "namespace")
	sa := fs.String("sa", "research-agent", "service account")
	audience := fs.String("audience", "aegress", "audience")
	ttl := fs.Duration("ttl", 30*time.Minute, "token TTL")
	subject := fs.String("subject", "", "override subject")
	if err := fs.Parse(args); err != nil {
		return err
	}
	sub := *subject
	if sub == "" {
		sub = "system:serviceaccount:" + *namespace + ":" + *sa
	}
	tok, err := poc.MintIdentityToken(*key, *issuer, sub, *audience, *ttl)
	if err != nil {
		return err
	}
	fmt.Print(tok)
	return nil
}

func runEcho(args []string) error {
	fs := flag.NewFlagSet("echo-upstream", flag.ExitOnError)
	listen := fs.String("listen", "0.0.0.0:10443", "listen address")
	certFile := fs.String("cert", "/etc/aegress-poc/upstream.crt", "")
	keyFile := fs.String("key", "/etc/aegress-poc/upstream.key", "")
	plain := fs.Bool("plain-http", false, "serve plain HTTP instead of TLS")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	var serveLn net.Listener = ln
	if !*plain {
		cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			return err
		}
		serveLn = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	}
	handler := func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		xkey := r.Header.Get("X-Api-Key")
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/stream" {
			w.Header().Set("Content-Type", "text/event-stream")
			fl := w.(http.Flusher)
			for i := 0; i < 5; i++ {
				fmt.Fprintf(w, "event: tick\ndata: %d\n\n", i)
				fl.Flush()
				select {
				case <-r.Context().Done():
					return
				case <-time.After(50 * time.Millisecond):
				}
			}
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"server":   r.Host,
			"method":   r.Method,
			"path":     r.URL.Path,
			"auth":     auth,
			"x_api":    xkey,
			"body":     string(body),
			"proto":    r.Proto,
			"has_auth": auth != "",
		})
	}
	srv := &http.Server{Handler: http.HandlerFunc(handler), ReadHeaderTimeout: 10 * time.Second}
	fmt.Fprintf(os.Stderr, "echo upstream listening on %s\n", *listen)
	return srv.Serve(serveLn)
}
