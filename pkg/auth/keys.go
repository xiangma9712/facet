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
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// SigningAlgorithm identifies the JWS signature algorithm used for internal tokens
// and confirmation tickets.
type SigningAlgorithm string

const (
	// AlgES384 is the default algorithm: ECDSA over NIST P-384 with SHA-384 (RFC 7518).
	AlgES384 SigningAlgorithm = "ES384"

	// AlgMLDSA65 is the post-quantum opt-in algorithm: NIST FIPS 204 ML-DSA-65.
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

// SigningKey holds a private signing key with its Key ID (kid) and algorithm.
type SigningKey struct {
	KID       string
	Alg       SigningAlgorithm
	CreatedAt time.Time

	ecdsaPriv *ecdsa.PrivateKey
	mldsaPriv *mldsa65.PrivateKey
	mldsaPub  *mldsa65.PublicKey
}

// PublicKey holds a public verification key with its Key ID (kid) and algorithm.
type PublicKey struct {
	KID string
	Alg SigningAlgorithm

	ecdsaPub *ecdsa.PublicKey
	mldsaPub *mldsa65.PublicKey
}

// GenerateSigningKey generates a fresh key pair with a unique kid.
// If alg is empty, it defaults to AlgES384.
func GenerateSigningKey(alg SigningAlgorithm) (*SigningKey, error) {
	if alg == "" {
		alg = AlgES384
	}
	suffix, err := randomHex(6)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	kid := fmt.Sprintf("%s-%d-%s", string(alg), now.Unix(), suffix)

	switch alg {
	case AlgES384:
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ES384 key: %w", err)
		}
		return &SigningKey{
			KID:       kid,
			Alg:       AlgES384,
			CreatedAt: now,
			ecdsaPriv: priv,
		}, nil

	case AlgMLDSA65:
		pub, priv, err := mldsa65.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ML-DSA-65 key: %w", err)
		}
		return &SigningKey{
			KID:       kid,
			Alg:       AlgMLDSA65,
			CreatedAt: now,
			mldsaPriv: priv,
			mldsaPub:  pub,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported signing algorithm %q (supported: ES384, ML-DSA-65)", alg)
	}
}

// Sign signs msg according to k.Alg.
// For ES384, returns the fixed-width 96-byte raw R||S signature required by RFC 7518.
// For ML-DSA-65, returns the FIPS 204 signature bytes.
func (k *SigningKey) Sign(msg []byte) ([]byte, error) {
	switch k.Alg {
	case AlgES384:
		digest := sha512.Sum384(msg)
		r, s, err := ecdsa.Sign(rand.Reader, k.ecdsaPriv, digest[:])
		if err != nil {
			return nil, err
		}
		sig := make([]byte, p384CoordBytes*2)
		r.FillBytes(sig[:p384CoordBytes])
		s.FillBytes(sig[p384CoordBytes:])
		return sig, nil

	case AlgMLDSA65:
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(k.mldsaPriv, msg, nil, false, sig); err != nil {
			return nil, err
		}
		return sig, nil

	default:
		return nil, fmt.Errorf("unsupported signing algorithm %q", k.Alg)
	}
}

// Public returns the verification PublicKey corresponding to k.
func (k *SigningKey) Public() PublicKey {
	switch k.Alg {
	case AlgES384:
		return PublicKey{
			KID:      k.KID,
			Alg:      AlgES384,
			ecdsaPub: &k.ecdsaPriv.PublicKey,
		}
	case AlgMLDSA65:
		return PublicKey{
			KID:      k.KID,
			Alg:      AlgMLDSA65,
			mldsaPub: k.mldsaPub,
		}
	default:
		return PublicKey{KID: k.KID, Alg: k.Alg}
	}
}

// JWK serializes the public half of k as a JWK.
func (k *SigningKey) JWK() JWK {
	return k.Public().JWK()
}

// JWK serializes p as a JWK.
func (p PublicKey) JWK() JWK {
	switch p.Alg {
	case AlgES384:
		xBuf := make([]byte, p384CoordBytes)
		yBuf := make([]byte, p384CoordBytes)
		p.ecdsaPub.X.FillBytes(xBuf)
		p.ecdsaPub.Y.FillBytes(yBuf)
		return JWK{
			Kty: "EC",
			Use: "sig",
			Alg: string(AlgES384),
			Kid: p.KID,
			Crv: "P-384",
			X:   base64.RawURLEncoding.EncodeToString(xBuf),
			Y:   base64.RawURLEncoding.EncodeToString(yBuf),
		}
	case AlgMLDSA65:
		return JWK{
			Kty: "AKP",
			Use: "sig",
			Alg: string(AlgMLDSA65),
			Kid: p.KID,
			Pub: base64.RawURLEncoding.EncodeToString(p.mldsaPub.Bytes()),
		}
	default:
		return JWK{Alg: string(p.Alg), Kid: p.KID}
	}
}

// Verify checks sig over msg using p.
func (p PublicKey) Verify(msg, sig []byte) bool {
	switch p.Alg {
	case AlgES384:
		if p.ecdsaPub == nil || len(sig) != p384CoordBytes*2 {
			return false
		}
		digest := sha512.Sum384(msg)
		r := new(big.Int).SetBytes(sig[:p384CoordBytes])
		s := new(big.Int).SetBytes(sig[p384CoordBytes:])
		return ecdsa.Verify(p.ecdsaPub, digest[:], r, s)

	case AlgMLDSA65:
		if p.mldsaPub == nil || len(sig) != mldsa65.SignatureSize {
			return false
		}
		return mldsa65.Verify(p.mldsaPub, msg, nil, sig)

	default:
		return false
	}
}

// ParseJWK converts a serialized JWK back into a usable PublicKey.
func ParseJWK(j JWK) (PublicKey, error) {
	if j.Kid == "" {
		return PublicKey{}, errors.New("jwk missing kid")
	}
	switch SigningAlgorithm(j.Alg) {
	case AlgES384:
		if j.Kty != "EC" || j.Crv != "P-384" {
			return PublicKey{}, fmt.Errorf("invalid ES384 jwk kty=%q crv=%q", j.Kty, j.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(j.X)
		if err != nil || len(xb) != p384CoordBytes {
			return PublicKey{}, errors.New("invalid ES384 jwk x coordinate")
		}
		yb, err := base64.RawURLEncoding.DecodeString(j.Y)
		if err != nil || len(yb) != p384CoordBytes {
			return PublicKey{}, errors.New("invalid ES384 jwk y coordinate")
		}
		curve := elliptic.P384()
		x := new(big.Int).SetBytes(xb)
		y := new(big.Int).SetBytes(yb)
		if !curve.IsOnCurve(x, y) {
			return PublicKey{}, errors.New("ES384 jwk point not on P-384 curve")
		}
		return PublicKey{
			KID:      j.Kid,
			Alg:      AlgES384,
			ecdsaPub: &ecdsa.PublicKey{Curve: curve, X: x, Y: y},
		}, nil

	case AlgMLDSA65:
		if j.Kty != "AKP" {
			return PublicKey{}, fmt.Errorf("invalid ML-DSA-65 jwk kty=%q", j.Kty)
		}
		pb, err := base64.RawURLEncoding.DecodeString(j.Pub)
		if err != nil {
			return PublicKey{}, fmt.Errorf("invalid ML-DSA-65 jwk pub: %w", err)
		}
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(pb); err != nil {
			return PublicKey{}, fmt.Errorf("unmarshal ML-DSA-65 public key: %w", err)
		}
		return PublicKey{
			KID:      j.Kid,
			Alg:      AlgMLDSA65,
			mldsaPub: &pk,
		}, nil

	default:
		return PublicKey{}, fmt.Errorf("unsupported jwk alg %q", j.Alg)
	}
}
