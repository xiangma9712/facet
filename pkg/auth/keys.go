package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// SigningAlgorithm identifies the JWS signature algorithm used for internal tokens
// and confirmation tickets.
type SigningAlgorithm string

const (
	// AlgES384 is the default algorithm: ECDSA over NIST P-384 with SHA-384 (RFC 7518).
	// Implemented purely with Go's standard library (zero external crypto dependencies).
	AlgES384 SigningAlgorithm = "ES384"

	// AlgMLDSA65 is the post-quantum opt-in algorithm: NIST FIPS 204 ML-DSA-65.
	// Import `_ "github.com/xiangma9712/facet/pkg/auth/pqc"` to register it.
	AlgMLDSA65 SigningAlgorithm = "ML-DSA-65"
)

const p384CoordBytes = 48

// JWK represents a public signing key serialized in a JWKS document.
// ES384 uses standard RFC 7517 EC fields (kty/crv/x/y);
// ML-DSA-65 uses the JOSE AKP (Algorithm Key Pair) representation (kty="AKP", pub=...).
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`

	// ECDSA P-384 public coordinates (base64url, 48 bytes each)
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`

	// ML-DSA-65 packed public key (base64url)
	Pub string `json:"pub,omitempty"`
}

// JWKSet is a JSON Web Key Set served at /.well-known/jwks.json.
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// AlgorithmProvider implements key generation, signing, verification, and JWK serialization
// for a pluggable JWS signing algorithm.
type AlgorithmProvider interface {
	GenerateKey() (
		sign func(msg []byte) ([]byte, error),
		verify func(msg, sig []byte) bool,
		toJWK func(kid string) JWK,
		err error,
	)
	ParseJWK(j JWK) (
		verify func(msg, sig []byte) bool,
		toJWK func(kid string) JWK,
		err error,
	)
}

var (
	algMu        sync.RWMutex
	algProviders = make(map[SigningAlgorithm]AlgorithmProvider)
)

// RegisterAlgorithm registers a pluggable AlgorithmProvider (for example, opt-in PQC ML-DSA-65
// via `_ "github.com/xiangma9712/facet/pkg/auth/pqc"`).
func RegisterAlgorithm(alg SigningAlgorithm, provider AlgorithmProvider) {
	algMu.Lock()
	defer algMu.Unlock()
	algProviders[alg] = provider
}

// IsAlgorithmRegistered reports whether alg has a registered provider.
func IsAlgorithmRegistered(alg SigningAlgorithm) bool {
	algMu.RLock()
	defer algMu.RUnlock()
	_, ok := algProviders[alg]
	return ok
}

func getAlgorithmProvider(alg SigningAlgorithm) (AlgorithmProvider, bool) {
	algMu.RLock()
	defer algMu.RUnlock()
	p, ok := algProviders[alg]
	return p, ok
}

func init() {
	RegisterAlgorithm(AlgES384, es384Provider{})
}

type es384Provider struct{}

func (es384Provider) GenerateKey() (func([]byte) ([]byte, error), func([]byte, []byte) bool, func(string) JWK, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate ES384 key: %w", err)
	}
	pub := &priv.PublicKey
	signFn := func(msg []byte) ([]byte, error) {
		digest := sha512.Sum384(msg)
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			return nil, err
		}
		sig := make([]byte, p384CoordBytes*2)
		r.FillBytes(sig[:p384CoordBytes])
		s.FillBytes(sig[p384CoordBytes:])
		return sig, nil
	}
	verifyFn, toJWKFn := es384PublicFuncs(pub)
	return signFn, verifyFn, toJWKFn, nil
}

func (es384Provider) ParseJWK(j JWK) (func([]byte, []byte) bool, func(string) JWK, error) {
	if j.Kty != "EC" || j.Crv != "P-384" {
		return nil, nil, fmt.Errorf("invalid ES384 jwk kty=%q crv=%q", j.Kty, j.Crv)
	}
	xb, err := base64.RawURLEncoding.DecodeString(j.X)
	if err != nil || len(xb) != p384CoordBytes {
		return nil, nil, errors.New("invalid ES384 jwk x coordinate")
	}
	yb, err := base64.RawURLEncoding.DecodeString(j.Y)
	if err != nil || len(yb) != p384CoordBytes {
		return nil, nil, errors.New("invalid ES384 jwk y coordinate")
	}
	uncompressed := make([]byte, 1+p384CoordBytes*2)
	uncompressed[0] = 0x04
	copy(uncompressed[1:1+p384CoordBytes], xb)
	copy(uncompressed[1+p384CoordBytes:], yb)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), uncompressed)
	if err != nil {
		return nil, nil, errors.New("ES384 jwk point not on P-384 curve")
	}
	verifyFn, toJWKFn := es384PublicFuncs(pub)
	return verifyFn, toJWKFn, nil
}

func es384PublicFuncs(pub *ecdsa.PublicKey) (func([]byte, []byte) bool, func(string) JWK) {
	verifyFn := func(msg, sig []byte) bool {
		if pub == nil || len(sig) != p384CoordBytes*2 {
			return false
		}
		digest := sha512.Sum384(msg)
		r := new(big.Int).SetBytes(sig[:p384CoordBytes])
		s := new(big.Int).SetBytes(sig[p384CoordBytes:])
		return ecdsa.Verify(pub, digest[:], r, s)
	}
	toJWKFn := func(kid string) JWK {
		raw, err := pub.Bytes()
		var xBuf, yBuf []byte
		if err == nil && len(raw) == 1+p384CoordBytes*2 && raw[0] == 0x04 {
			xBuf = raw[1 : 1+p384CoordBytes]
			yBuf = raw[1+p384CoordBytes:]
		}
		return JWK{
			Kty: "EC",
			Use: "sig",
			Alg: string(AlgES384),
			Kid: kid,
			Crv: "P-384",
			X:   base64.RawURLEncoding.EncodeToString(xBuf),
			Y:   base64.RawURLEncoding.EncodeToString(yBuf),
		}
	}
	return verifyFn, toJWKFn
}

// SigningKey holds a private signing key with its Key ID (kid) and algorithm.
type SigningKey struct {
	KID       string
	Alg       SigningAlgorithm
	CreatedAt time.Time

	signFn   func(msg []byte) ([]byte, error)
	verifyFn func(msg, sig []byte) bool
	toJWKFn  func(kid string) JWK
}

// PublicKey holds a public verification key with its Key ID (kid) and algorithm.
type PublicKey struct {
	KID string
	Alg SigningAlgorithm

	verifyFn func(msg, sig []byte) bool
	toJWKFn  func(kid string) JWK
}

// GenerateSigningKey generates a fresh key pair with a unique kid.
// If alg is empty, it defaults to AlgES384.
func GenerateSigningKey(alg SigningAlgorithm) (*SigningKey, error) {
	if alg == "" {
		alg = AlgES384
	}
	provider, ok := getAlgorithmProvider(alg)
	if !ok {
		if alg == AlgMLDSA65 {
			return nil, fmt.Errorf("algorithm %q not registered: import _ \"github.com/xiangma9712/facet/pkg/auth/pqc\" to enable ML-DSA-65", alg)
		}
		return nil, fmt.Errorf("unsupported signing algorithm %q", alg)
	}
	suffix, err := randomHex(6)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	kid := fmt.Sprintf("%s-%d-%s", string(alg), now.Unix(), suffix)

	signFn, verifyFn, toJWKFn, err := provider.GenerateKey()
	if err != nil {
		return nil, err
	}
	return &SigningKey{
		KID:       kid,
		Alg:       alg,
		CreatedAt: now,
		signFn:    signFn,
		verifyFn:  verifyFn,
		toJWKFn:   toJWKFn,
	}, nil
}

// Sign signs msg according to k.Alg.
func (k *SigningKey) Sign(msg []byte) ([]byte, error) {
	if k.signFn == nil {
		return nil, fmt.Errorf("signing key %q (%s) cannot sign", k.KID, k.Alg)
	}
	return k.signFn(msg)
}

// Public returns the verification PublicKey corresponding to k.
func (k *SigningKey) Public() PublicKey {
	return PublicKey{
		KID:      k.KID,
		Alg:      k.Alg,
		verifyFn: k.verifyFn,
		toJWKFn:  k.toJWKFn,
	}
}

// JWK serializes the public half of k as a JWK.
func (k *SigningKey) JWK() JWK {
	return k.Public().JWK()
}

// JWK serializes p as a JWK.
func (p PublicKey) JWK() JWK {
	if p.toJWKFn == nil {
		return JWK{Alg: string(p.Alg), Kid: p.KID}
	}
	return p.toJWKFn(p.KID)
}

// Verify checks sig over msg using p.
func (p PublicKey) Verify(msg, sig []byte) bool {
	if p.verifyFn == nil {
		return false
	}
	return p.verifyFn(msg, sig)
}

// ParseJWK converts a serialized JWK back into a usable PublicKey.
func ParseJWK(j JWK) (PublicKey, error) {
	if j.Kid == "" {
		return PublicKey{}, errors.New("jwk missing kid")
	}
	alg := SigningAlgorithm(j.Alg)
	provider, ok := getAlgorithmProvider(alg)
	if !ok {
		if alg == AlgMLDSA65 {
			return PublicKey{}, fmt.Errorf("algorithm %q not registered: import _ \"github.com/xiangma9712/facet/pkg/auth/pqc\" to enable ML-DSA-65", alg)
		}
		return PublicKey{}, fmt.Errorf("unsupported jwk alg %q", j.Alg)
	}
	verifyFn, toJWKFn, err := provider.ParseJWK(j)
	if err != nil {
		return PublicKey{}, err
	}
	return PublicKey{
		KID:      j.Kid,
		Alg:      alg,
		verifyFn: verifyFn,
		toJWKFn:  toJWKFn,
	}, nil
}
