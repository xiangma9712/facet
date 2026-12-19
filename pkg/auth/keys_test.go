package auth_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xiangma9712/facet/pkg/auth"
)

func TestES384Default_RemoteJWKSAndRotation(t *testing.T) {
	km, err := auth.NewRotatingKeyManager() // defaults: ES384, 3h rotation, retain 2
	if err != nil {
		t.Fatal(err)
	}
	if km.Current().Alg != auth.AlgES384 {
		t.Fatalf("expected default algorithm ES384, got %s", km.Current().Alg)
	}

	jwksSrv := httptest.NewServer(km.JWKSHandler())
	defer jwksSrv.Close()

	provider := auth.NewRemoteJWKSProvider(jwksSrv.URL, jwksSrv.Client())
	provider.RefreshCooldown = 0 // allow immediate refresh in unit test

	exchanger := auth.NewLocalTokenExchanger("web-bff", auth.SurfaceWeb, "core", km, time.Minute, []string{"orders:read"})
	verifier := auth.NewVerifier("core", map[string]auth.TrustedIssuer{
		"web-bff": {
			KeyProvider:    provider,
			AllowedSurface: auth.SurfaceWeb,
			ScopeCeiling:   []string{"orders:read"},
		},
	})

	// 1. Mint token with initial key (kid #1).
	tok1, _, err := exchanger.Exchange(&auth.EdgeIdentity{Subject: "user:alice", GrantedScopes: []string{"orders:read"}}, auth.ExchangeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p1, err := verifier.VerifyContext(context.Background(), tok1)
	if err != nil {
		t.Fatalf("verify tok1 failed: %v", err)
	}
	if p1.Subject != "user:alice" {
		t.Fatalf("unexpected subject: %s", p1.Subject)
	}

	// 2. Rotate key (simulating 3-hour rotation) -> new kid #2!
	oldKID := km.Current().KID
	newKey, err := km.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	if newKey.KID == oldKID {
		t.Fatal("expected rotated key to have a new kid")
	}

	// 3. Mint token with rotated key (kid #2) -> Verifier auto-refreshes remote JWKS on kid miss!
	tok2, _, err := exchanger.Exchange(&auth.EdgeIdentity{Subject: "user:bob", GrantedScopes: []string{"orders:read"}}, auth.ExchangeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := verifier.VerifyContext(context.Background(), tok2)
	if err != nil {
		t.Fatalf("verify tok2 after rotation failed: %v", err)
	}
	if p2.Subject != "user:bob" {
		t.Fatalf("unexpected subject: %s", p2.Subject)
	}

	// 4. Token #1 (signed with previous retained key) STILL verifies during overlap window!
	if _, err := verifier.VerifyContext(context.Background(), tok1); err != nil {
		t.Fatalf("expected retained previous key to verify tok1 during overlap, got: %v", err)
	}
}

func TestMLDSA65_PQCOptInAndAlgPinning(t *testing.T) {
	km, err := auth.NewRotatingKeyManager(auth.WithAlgorithm(auth.AlgMLDSA65))
	if err != nil {
		t.Fatal(err)
	}
	if km.Current().Alg != auth.AlgMLDSA65 {
		t.Fatalf("expected ML-DSA-65, got %s", km.Current().Alg)
	}

	jwksSrv := httptest.NewServer(km.JWKSHandler())
	defer jwksSrv.Close()

	provider := auth.NewRemoteJWKSProvider(jwksSrv.URL, jwksSrv.Client())
	exchanger := auth.NewLocalTokenExchanger("mcp-bff", auth.SurfaceMCP, "core", km, time.Minute, []string{"orders:read"})

	// Verifier explicitly requiring ML-DSA-65 succeeds.
	pqcVerifier := auth.NewVerifier("core", map[string]auth.TrustedIssuer{
		"mcp-bff": {
			KeyProvider:    provider,
			AllowedSurface: auth.SurfaceMCP,
			ScopeCeiling:   []string{"orders:read"},
			AllowedAlgs:    []auth.SigningAlgorithm{auth.AlgMLDSA65},
		},
	})
	tok, _, err := exchanger.Exchange(&auth.EdgeIdentity{Subject: "user:alice", GrantedScopes: []string{"orders:read"}}, auth.ExchangeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := pqcVerifier.VerifyContext(context.Background(), tok)
	if err != nil {
		t.Fatalf("verify ML-DSA-65 token failed: %v", err)
	}
	if p.Subject != "user:alice" {
		t.Fatalf("unexpected subject: %s", p.Subject)
	}

	// Verifier restricting issuer to ES384-only rejects ML-DSA-65 token cleanly.
	esOnlyVerifier := auth.NewVerifier("core", map[string]auth.TrustedIssuer{
		"mcp-bff": {
			KeyProvider:    provider,
			AllowedSurface: auth.SurfaceMCP,
			AllowedAlgs:    []auth.SigningAlgorithm{auth.AlgES384},
		},
	})
	if _, err := esOnlyVerifier.VerifyContext(context.Background(), tok); !errors.Is(err, auth.ErrDisallowedAlg) {
		t.Fatalf("expected ErrDisallowedAlg, got: %v", err)
	}
}
