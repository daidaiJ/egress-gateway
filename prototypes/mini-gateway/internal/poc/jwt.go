package poc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

type Identity struct {
	Namespace      string
	ServiceAccount string
	Subject        string
	Issuer         string
	Audience       string
	ExpiresAt      time.Time
	RawToken       string
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	X   string `json:"x"`
	Y   string `json:"y"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type Verifier struct {
	Issuer   string
	Audience string
	keys     map[string]crypto.PublicKey
	keyAlgs  map[string]string
	now      func() time.Time
}

func NewVerifier(issuer, audience string, jwksData []byte) (*Verifier, error) {
	var set JWKS
	if err := json.Unmarshal(jwksData, &set); err != nil {
		return nil, fmt.Errorf("parse jwks: %w", err)
	}
	v := &Verifier{
		Issuer:   issuer,
		Audience: audience,
		keys:     make(map[string]crypto.PublicKey),
		keyAlgs:  make(map[string]string),
		now:      time.Now,
	}
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "EC":
			if k.Crv != "P-256" {
				return nil, fmt.Errorf("unsupported ec curve %q", k.Crv)
			}
			xb, err := base64.RawURLEncoding.DecodeString(k.X)
			if err != nil {
				return nil, fmt.Errorf("bad jwk x: %w", err)
			}
			yb, err := base64.RawURLEncoding.DecodeString(k.Y)
			if err != nil {
				return nil, fmt.Errorf("bad jwk y: %w", err)
			}
			key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
			v.keys[k.Kid] = key
			v.keyAlgs[k.Kid] = "ES256"
		case "RSA":
			nb, err := base64.RawURLEncoding.DecodeString(k.N)
			if err != nil {
				return nil, fmt.Errorf("bad jwk n: %w", err)
			}
			eb, err := base64.RawURLEncoding.DecodeString(k.E)
			if err != nil {
				return nil, fmt.Errorf("bad jwk e: %w", err)
			}
			v.keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
			v.keyAlgs[k.Kid] = "RS256"
		}
	}
	if len(v.keys) == 0 {
		return nil, errors.New("jwks has no usable keys")
	}
	return v, nil
}

var errBadJWT = errors.New("invalid identity token")

func (v *Verifier) Verify(token string) (*Identity, error) {
	if token == "" || len(token) > 16*1024 {
		return nil, fmt.Errorf("%w: missing or oversized", errBadJWT)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: not compact jws", errBadJWT)
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header encoding", errBadJWT)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload encoding", errBadJWT)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature encoding", errBadJWT)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("%w: header json", errBadJWT)
	}
	switch header.Alg {
	case "ES256", "RS256":
	default:
		return nil, fmt.Errorf("%w: alg %s not allowed", errBadJWT, header.Alg)
	}
	pub, ok := v.keys[header.Kid]
	if !ok {
		return nil, fmt.Errorf("%w: unknown kid", errBadJWT)
	}
	if v.keyAlgs[header.Kid] != header.Alg {
		return nil, fmt.Errorf("%w: alg/kid mismatch", errBadJWT)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if len(sig) != 64 {
			return nil, fmt.Errorf("%w: bad es256 signature length", errBadJWT)
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(k, digest[:], r, s) {
			return nil, fmt.Errorf("%w: bad signature", errBadJWT)
		}
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig); err != nil {
			return nil, fmt.Errorf("%w: bad signature", errBadJWT)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported key type", errBadJWT)
	}

	var claims struct {
		Iss string          `json:"iss"`
		Sub string          `json:"sub"`
		Aud json.RawMessage `json:"aud"`
		Exp int64           `json:"exp"`
		Nbf int64           `json:"nbf"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: payload json", errBadJWT)
	}
	now := v.now()
	const skew = 30 * time.Second
	if claims.Iss != v.Issuer {
		return nil, fmt.Errorf("%w: unknown issuer", errBadJWT)
	}
	if !audienceContains(claims.Aud, v.Audience) {
		return nil, fmt.Errorf("%w: bad audience", errBadJWT)
	}
	exp := time.Unix(claims.Exp, 0)
	if claims.Exp == 0 || !now.Before(exp) {
		return nil, fmt.Errorf("%w: expired", errBadJWT)
	}
	if now.Add(skew).Before(time.Unix(claims.Nbf, 0)) {
		return nil, fmt.Errorf("%w: not yet valid", errBadJWT)
	}
	const prefix = "system:serviceaccount:"
	if !strings.HasPrefix(claims.Sub, prefix) {
		return nil, fmt.Errorf("%w: bad subject", errBadJWT)
	}
	rest := strings.TrimPrefix(claims.Sub, prefix)
	sp := strings.Split(rest, ":")
	if len(sp) != 2 || sp[0] == "" || sp[1] == "" {
		return nil, fmt.Errorf("%w: bad serviceaccount subject", errBadJWT)
	}
	return &Identity{
		Namespace:      sp[0],
		ServiceAccount: sp[1],
		Subject:        claims.Sub,
		Issuer:         claims.Iss,
		Audience:       v.Audience,
		ExpiresAt:      exp,
		RawToken:       token,
	}, nil
}

func audienceContains(raw json.RawMessage, want string) bool {
	if len(raw) == 0 {
		return false
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return one == want
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		for _, a := range many {
			if a == want {
				return true
			}
		}
	}
	return false
}
