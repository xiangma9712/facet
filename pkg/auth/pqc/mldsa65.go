// Package pqc registers opt-in post-quantum signing algorithms (NIST FIPS 204 ML-DSA-65)
// with pkg/auth so users who only need standard ES384 do not pull in cloudflare/circl.
//
// Enable with a blank import:
//
//	import _ "github.com/xiangma9712/facet/pkg/auth/pqc"
package pqc

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/xiangma9712/facet/pkg/auth"
)

func init() {
	auth.RegisterAlgorithm(auth.AlgMLDSA65, mldsa65Provider{})
}

type mldsa65Provider struct{}

func (mldsa65Provider) GenerateKey() (func([]byte) ([]byte, error), func([]byte, []byte) bool, func(string) auth.JWK, error) {
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate ML-DSA-65 key: %w", err)
	}
	signFn := func(msg []byte) ([]byte, error) {
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(priv, msg, nil, false, sig); err != nil {
			return nil, err
		}
		return sig, nil
	}
	verifyFn, toJWKFn := mldsa65PublicFuncs(pub)
	return signFn, verifyFn, toJWKFn, nil
}

func (mldsa65Provider) ParseJWK(j auth.JWK) (func([]byte, []byte) bool, func(string) auth.JWK, error) {
	if j.Kty != "AKP" {
		return nil, nil, fmt.Errorf("invalid ML-DSA-65 jwk kty=%q", j.Kty)
	}
	pb, err := base64.RawURLEncoding.DecodeString(j.Pub)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid ML-DSA-65 jwk pub: %w", err)
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(pb); err != nil {
		return nil, nil, fmt.Errorf("unmarshal ML-DSA-65 public key: %w", err)
	}
	verifyFn, toJWKFn := mldsa65PublicFuncs(&pk)
	return verifyFn, toJWKFn, nil
}

func mldsa65PublicFuncs(pub *mldsa65.PublicKey) (func([]byte, []byte) bool, func(string) auth.JWK) {
	verifyFn := func(msg, sig []byte) bool {
		if pub == nil || len(sig) != mldsa65.SignatureSize {
			return false
		}
		return mldsa65.Verify(pub, msg, nil, sig)
	}
	toJWKFn := func(kid string) auth.JWK {
		return auth.JWK{
			Kty: "AKP",
			Use: "sig",
			Alg: string(auth.AlgMLDSA65),
			Kid: kid,
			Pub: base64.RawURLEncoding.EncodeToString(pub.Bytes()),
		}
	}
	return verifyFn, toJWKFn
}
