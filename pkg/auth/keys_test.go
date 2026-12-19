package auth_test

import (
	"context"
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
