package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// InternalTokenHeader is the gRPC/HTTP metadata header carrying the short-lived exchanged token from BFF to Core.
const InternalTokenHeader = "X-Facet-Internal-Token"

var (
	ErrInvalidToken    = errors.New("invalid internal token")
	ErrExpiredToken    = errors.New("internal token expired")
	ErrUntrustedIssuer = errors.New("untrusted token issuer")
	ErrSurfaceMismatch = errors.New("token surface does not match issuer binding")
	ErrScopeViolation  = errors.New("token contains scope outside issuer ceiling")
	ErrDisallowedAlg   = errors.New("disallowed signing algorithm")
)

type jwtHeader struct {
	Alg SigningAlgorithm `json:"alg"`
	Typ string           `json:"typ"`
	Kid string           `json:"kid"`
}

// LocalTokenExchanger signs short-lived internal tokens at the BFF edge using a
// RotatingKeyManager (ES384 by default, or ML-DSA-65 PQC opt-in) with automatic kid headers,
// surface pinning, and scope attenuation.
type LocalTokenExchanger struct {
	issuer       string
	surface      Surface
	audience     string
	keys         *RotatingKeyManager
	ttl          time.Duration
	scopeCeiling map[string]struct{}
	now          func() time.Time
}

// NewLocalTokenExchanger creates a BFF-edge TokenExchanger backed by a RotatingKeyManager.
func NewLocalTokenExchanger(issuer string, surface Surface, audience string, keys *RotatingKeyManager, ttl time.Duration, scopeCeiling []string) *LocalTokenExchanger {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	ceiling := make(map[string]struct{}, len(scopeCeiling))
	for _, s := range scopeCeiling {
		ceiling[s] = struct{}{}
	}
	return &LocalTokenExchanger{
		issuer:       issuer,
		surface:      surface,
		audience:     audience,
		keys:         keys,
		ttl:          ttl,
		scopeCeiling: ceiling,
		now:          time.Now,
	}
}

// Exchange attenuates scopes against the surface ceiling and mints a short-lived JWS
// signed with the active key (including its kid and alg).
func (e *LocalTokenExchanger) Exchange(id *EdgeIdentity, opts ExchangeOptions) (string, *Principal, error) {
	if id == nil || id.Subject == "" {
		return "", nil, fmt.Errorf("%w: empty subject", ErrInvalidToken)
	}
	activeKey := e.keys.Current()
	if activeKey == nil {
		return "", nil, fmt.Errorf("%w: no active signing key", ErrInvalidToken)
	}

	attenuated := attenuateScopes(id.GrantedScopes, e.scopeCeiling, opts.RequestedScopes)
	assurances := mergeAssurances(id.Assurances, opts.ExtraAssurances)

	now := e.now().UTC()
	jti, err := randomHex(12)
	if err != nil {
		return "", nil, err
	}

	principal := &Principal{
		Subject:    id.Subject,
		Actor:      id.Actor,
		TenantID:   id.TenantID,
		Surface:    e.surface,
		Scopes:     attenuated,
		Assurances: assurances,
		TokenID:    jti,
		Issuer:     e.issuer,
		Audience:   e.audience,
		IssuedAt:   now.Unix(),
		ExpiresAt:  now.Add(e.ttl).Unix(),
	}

	hdrBytes, err := json.Marshal(jwtHeader{
		Alg: activeKey.Alg,
		Typ: "JWT",
		Kid: activeKey.KID,
	})
	if err != nil {
		return "", nil, err
	}
	payloadBytes, err := json.Marshal(principal)
	if err != nil {
		return "", nil, err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig, err := activeKey.Sign([]byte(signingInput))
	if err != nil {
		return "", nil, fmt.Errorf("sign internal token: %w", err)
	}
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	return token, principal, nil
}

// TrustedIssuer binds an issuer's dynamic KeyProvider (e.g. RemoteJWKSProvider)
// to a specific Surface, scope ceiling, and allowed signing algorithms.
type TrustedIssuer struct {
	KeyProvider    KeyProvider
	AllowedSurface Surface
	ScopeCeiling   []string
	// AllowedAlgs optionally restricts accepted JWS algorithms (defaults to [ES384, ML-DSA-65]).
	AllowedAlgs []SigningAlgorithm
}

// Verifier verifies exchanged internal tokens at Core service boundaries.
type Verifier struct {
	audience string
	issuers  map[string]TrustedIssuer
	now      func() time.Time
	skew     time.Duration
}

// NewVerifier creates a Core-side Verifier for internal tokens.
func NewVerifier(audience string, issuers map[string]TrustedIssuer) *Verifier {
	copied := make(map[string]TrustedIssuer, len(issuers))
	for k, v := range issuers {
		copied[k] = v
	}
	return &Verifier{
		audience: audience,
		issuers:  copied,
		now:      time.Now,
		skew:     5 * time.Second,
	}
}

// Verify verifies token using context.Background().
func (v *Verifier) Verify(token string) (*Principal, error) {
	return v.VerifyContext(context.Background(), token)
}

// VerifyContext parses, resolves the signing key by kid (auto-refreshing remote JWKS on rotation),
// verifies algorithm pinning, signature, expiry, issuer-surface binding, and scope ceiling.
func (v *Verifier) VerifyContext(ctx context.Context, token string) (*Principal, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: malformed compact token", ErrInvalidToken)
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: bad header encoding", ErrInvalidToken)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, fmt.Errorf("%w: bad header json", ErrInvalidToken)
	}
	if hdr.Kid == "" {
		return nil, fmt.Errorf("%w: missing kid header", ErrInvalidToken)
	}
	if hdr.Alg != AlgES384 && hdr.Alg != AlgMLDSA65 {
		return nil, fmt.Errorf("%w: %q", ErrDisallowedAlg, hdr.Alg)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: bad payload encoding", ErrInvalidToken)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: bad signature encoding", ErrInvalidToken)
	}

	var p Principal
	if err := json.Unmarshal(payloadBytes, &p); err != nil {
		return nil, fmt.Errorf("%w: bad payload json", ErrInvalidToken)
	}

	trusted, ok := v.issuers[p.Issuer]
	if !ok || trusted.KeyProvider == nil {
		return nil, fmt.Errorf("%w: %q", ErrUntrustedIssuer, p.Issuer)
	}

	if len(trusted.AllowedAlgs) > 0 && !slices.Contains(trusted.AllowedAlgs, hdr.Alg) {
		return nil, fmt.Errorf("%w: %q not allowed for issuer %q", ErrDisallowedAlg, hdr.Alg, p.Issuer)
	}

	pubKey, err := trusted.KeyProvider.ResolveKey(ctx, hdr.Kid)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve key %q: %v", ErrInvalidToken, hdr.Kid, err)
	}
	if pubKey.Alg != hdr.Alg {
		return nil, fmt.Errorf("%w: header alg %q mismatches key alg %q", ErrDisallowedAlg, hdr.Alg, pubKey.Alg)
	}

	signingInput := parts[0] + "." + parts[1]
	if !pubKey.Verify([]byte(signingInput), sigBytes) {
		return nil, fmt.Errorf("%w: signature verification failed", ErrInvalidToken)
	}

	now := v.now().UTC().Unix()
	if p.ExpiresAt+int64(v.skew.Seconds()) < now {
		return nil, ErrExpiredToken
	}
	if v.audience != "" && p.Audience != v.audience {
		return nil, fmt.Errorf("%w: audience mismatch %q", ErrInvalidToken, p.Audience)
	}
	if trusted.AllowedSurface != "" && p.Surface != trusted.AllowedSurface {
		return nil, fmt.Errorf("%w: got %q expected %q", ErrSurfaceMismatch, p.Surface, trusted.AllowedSurface)
	}
	if len(trusted.ScopeCeiling) > 0 {
		for _, s := range p.Scopes {
			if !slices.Contains(trusted.ScopeCeiling, s) {
				return nil, fmt.Errorf("%w: %q", ErrScopeViolation, s)
			}
		}
	}

	return &p, nil
}

func attenuateScopes(granted []string, ceiling map[string]struct{}, requested []string) []string {
	reqSet := make(map[string]struct{}, len(requested))
	for _, s := range requested {
		reqSet[s] = struct{}{}
	}
	out := make([]string, 0, len(granted))
	seen := make(map[string]struct{}, len(granted))
	for _, s := range granted {
		if _, dup := seen[s]; dup {
			continue
		}
		if len(ceiling) > 0 {
			if _, ok := ceiling[s]; !ok {
				continue
			}
		}
		if len(reqSet) > 0 {
			if _, ok := reqSet[s]; !ok {
				continue
			}
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func mergeAssurances(a, b []AssuranceLevel) []AssuranceLevel {
	out := make([]AssuranceLevel, 0, len(a)+len(b))
	for _, x := range a {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
