package pqc_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xiangma9712/facet/pkg/auth"
	_ "github.com/xiangma9712/facet/pkg/auth/pqc"
)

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
