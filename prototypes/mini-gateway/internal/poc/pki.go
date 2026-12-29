package poc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const pocKeyID = "poc-1"

type keyPair struct {
	key *ecdsa.PrivateKey
	pem []byte
}

func generateKey() (keyPair, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return keyPair{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return keyPair{}, err
	}
	return keyPair{key: k, pem: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}, nil
}

func randomSerial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

type caBundle struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
}

func createRootCA(dir, name string, now time.Time) (caBundle, error) {
	kp, err := generateKey()
	if err != nil {
		return caBundle{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return caBundle{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Aegress PoC " + name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &kp.key.PublicKey, kp.key)
	if err != nil {
		return caBundle{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return caBundle{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".crt"), certPEM(der), 0600); err != nil {
		return caBundle{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".key"), kp.pem, 0600); err != nil {
		return caBundle{}, err
	}
	return caBundle{cert: cert, key: kp.key, der: der}, nil
}

func signLeaf(dir, name string, parent caBundle, dnsNames []string, isCA bool, now time.Time) (caBundle, error) {
	kp, err := generateKey()
	if err != nil {
		return caBundle{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return caBundle{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	if isCA {
		tmpl.IsCA = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		tmpl.ExtKeyUsage = nil
		tmpl.MaxPathLen = 0
		tmpl.MaxPathLenZero = true
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent.cert, &kp.key.PublicKey, parent.key)
	if err != nil {
		return caBundle{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return caBundle{}, err
	}
	chain := append(certPEM(der), certPEM(parent.der)...)
	if isCA {
		// Intermediate file contains only the intermediate; the workload root is trusted separately.
		chain = certPEM(der)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".crt"), chain, 0600); err != nil {
		return caBundle{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".key"), kp.pem, 0600); err != nil {
		return caBundle{}, err
	}
	return caBundle{cert: cert, key: kp.key, der: der}, nil
}

// GeneratePKI creates the self-contained test PKI described in the PoC README.
func GeneratePKI(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	now := time.Now()
	publicCA, err := createRootCA(dir, "public-ca", now)
	if err != nil {
		return err
	}
	controlCA, err := createRootCA(dir, "control-ca", now)
	if err != nil {
		return err
	}
	workloadRoot, err := createRootCA(dir, "workload-root", now)
	if err != nil {
		return err
	}
	if _, err := signLeaf(dir, "upstream", publicCA, []string{"api.example.test", "blocked.example.test", "api2.example.test"}, false, now); err != nil {
		return err
	}
	if _, err := signLeaf(dir, "gateway-serving", controlCA, []string{"aegress-gateway", "aegress-gateway.aegress-system.svc", "localhost"}, false, now); err != nil {
		return err
	}
	if _, err := signLeaf(dir, "gateway-mitm", workloadRoot, nil, true, now); err != nil {
		return err
	}
	idKey, err := generateKey()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "identity.key"), idKey.pem, 0600); err != nil {
		return err
	}
	x := base64.RawURLEncoding.EncodeToString(idKey.key.X.FillBytes(make([]byte, 32)))
	y := base64.RawURLEncoding.EncodeToString(idKey.key.Y.FillBytes(make([]byte, 32)))
	jwks := JWKS{Keys: []JWK{{Kty: "EC", Crv: "P-256", Kid: pocKeyID, Use: "sig", Alg: "ES256", X: x, Y: y}}}
	jwksBytes, err := json.MarshalIndent(jwks, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "identity-jwks.json"), jwksBytes, 0600)
}

// MintIdentityToken signs a compact JWT shaped like a projected Kubernetes ServiceAccount token.
func MintIdentityToken(keyFile, issuer, subject, audience string, ttl time.Duration) (string, error) {
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", fmt.Errorf("no pem in %s", keyFile)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return "", err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return "", fmt.Errorf("identity key is not ECDSA")
	}
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": pocKeyID, "typ": "JWT"})
	now := time.Now()
	claims, _ := json.Marshal(map[string]any{
		"iss": issuer,
		"sub": subject,
		"aud": audience,
		"iat": now.Unix(),
		"nbf": now.Add(-10 * time.Second).Unix(),
		"exp": now.Add(ttl).Unix(),
	})
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", err
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
