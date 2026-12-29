package poc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

func LoadCAPool(files ...string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, f := range files {
		if f == "" {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read ca %s: %w", f, err)
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("no certificate in %s", f)
		}
	}
	return pool, nil
}

func LoadTLSCert(certFile, keyFile string) (tls.Certificate, error) {
	return tls.LoadX509KeyPair(certFile, keyFile)
}

type Issuer struct {
	Cert    *x509.Certificate
	CertDER []byte
	Key     crypto.Signer
}

func LoadIssuer(certFile, keyFile string) (*Issuer, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("no cert pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("no key pem")
	}
	var signer crypto.Signer
	if k, err := x509.ParseECPrivateKey(kb.Bytes); err == nil {
		signer = k
	} else if k, err := x509.ParsePKCS8PrivateKey(kb.Bytes); err == nil {
		ec, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("unsupported issuer key type")
		}
		signer = ec
	} else {
		return nil, err
	}
	return &Issuer{Cert: cert, CertDER: cert.Raw, Key: signer}, nil
}

func (i *Issuer) SignLeaf(host string, ttl time.Duration) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialBytes := make([]byte, 16)
	if _, err := rand.Read(serialBytes); err != nil {
		return tls.Certificate{}, err
	}
	serial := new(big.Int).SetBytes(serialBytes)
	now := time.Now()
	notAfter := now.Add(ttl)
	if notAfter.After(i.Cert.NotAfter) {
		notAfter = i.Cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, i.Cert, &key.PublicKey, i.Key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der, i.CertDER},
		PrivateKey:  key,
	}, nil
}

type leafEntry struct {
	cert      tls.Certificate
	expiresAt time.Time
}

type CertCache struct {
	issuer     *Issuer
	ttl        time.Duration
	maxEntries int

	mu    sync.Mutex
	items map[string]leafEntry
}

func NewCertCache(issuer *Issuer, ttl time.Duration, maxEntries int) *CertCache {
	if ttl <= 0 {
		ttl = time.Hour
	}
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	return &CertCache{issuer: issuer, ttl: ttl, maxEntries: maxEntries, items: make(map[string]leafEntry)}
}

func (c *CertCache) Get(host string) (tls.Certificate, error) {
	now := time.Now()
	c.mu.Lock()
	if e, ok := c.items[host]; ok && now.Before(e.expiresAt) {
		c.mu.Unlock()
		return e.cert, nil
	}
	if len(c.items) >= c.maxEntries {
		// Bounded cache: drop expired entries, then an arbitrary oldest-less entry.
		for k, e := range c.items {
			if now.After(e.expiresAt) {
				delete(c.items, k)
			}
		}
		if len(c.items) >= c.maxEntries {
			for k := range c.items {
				delete(c.items, k)
				break
			}
		}
	}
	c.mu.Unlock()

	cert, err := c.issuer.SignLeaf(host, c.ttl)
	if err != nil {
		return tls.Certificate{}, err
	}
	c.mu.Lock()
	c.items[host] = leafEntry{cert: cert, expiresAt: now.Add(c.ttl - time.Minute)}
	c.mu.Unlock()
	return cert, nil
}

// NewECKeyPEM returns a PKCS#8 PEM encoded ECDSA P-256 key and its public key.
func NewECKeyPEM() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func RandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
