package auth

import (
	"crypto/ed25519"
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

// InternalTokenHeader is the HTTP/gRPC metadata header used to carry the exchanged internal token from BFF to Core.
const InternalTokenHeader = "X-Facet-Internal-Token"

var (
	ErrInvalidToken    = errors.New("invalid internal token")
	ErrExpiredToken    = errors.New("internal token expired")
	ErrUntrustedIssuer = errors.New("untrusted token issuer")
	ErrSurfaceMismatch = errors.New("token surface does not match issuer binding")
	ErrScopeViolation  = errors.New("token contains scope outside issuer ceiling")
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// LocalEd25519Exchanger signs short-lived internal tokens directly at the BFF edge
// with zero extra network hops while enforcing surface pinning and scope attenuation.
type LocalEd25519Exchanger struct {
	issuer       string
	surface      Surface
	audience     string
	privateKey   ed25519.PrivateKey
	ttl          time.Duration
	scopeCeiling map[string]struct{}
	now          func() time.Time
}

// NewLocalEd25519Exchanger creates a local Ed25519-backed TokenExchanger bound to one Surface and scope ceiling.
func NewLocalEd25519Exchanger(issuer string, surface Surface, audience string, priv ed25519.PrivateKey, ttl time.Duration, scopeCeiling []string) *LocalEd25519Exchanger {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	ceiling := make(map[string]struct{}, len(scopeCeiling))
	for _, s := range scopeCeiling {
		ceiling[s] = struct{}{}
	}
	return &LocalEd25519Exchanger{
		issuer:       issuer,
		surface:      surface,
		audience:     audience,
		privateKey:   priv,
		ttl:          ttl,
		scopeCeiling: ceiling,
		now:          time.Now,
	}
}

// Exchange attenuates scopes against the surface ceiling and mints a short-lived Ed25519 JWT.
func (e *LocalEd25519Exchanger) Exchange(id *EdgeIdentity, opts ExchangeOptions) (string, *Principal, error) {
	if id == nil || id.Subject == "" {
		return "", nil, fmt.Errorf("%w: empty subject", ErrInvalidToken)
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

	hdrBytes, err := json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "JWT"})
	if err != nil {
		return "", nil, err
	}
	payloadBytes, err := json.Marshal(principal)
	if err != nil {
		return "", nil, err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := ed25519.Sign(e.privateKey, []byte(signingInput))
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	return token, principal, nil
}

// TrustedIssuer binds an issuer's Ed25519 public key to a specific Surface and maximum scope ceiling.
// Even if a single BFF signing key is compromised, it cannot mint tokens for another Surface or higher scopes.
type TrustedIssuer struct {
	PublicKey      ed25519.PublicKey
	AllowedSurface Surface
	ScopeCeiling   []string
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

// Verify parses, validates signature/expiry/issuer-surface binding/scope ceiling, and returns the Principal.
func (v *Verifier) Verify(token string) (*Principal, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: malformed compact token", ErrInvalidToken)
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: bad header encoding", ErrInvalidToken)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "EdDSA" {
		return nil, fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidToken, hdr.Alg)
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
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUntrustedIssuer, p.Issuer)
	}

	signingInput := parts[0] + "." + parts[1]
	if !ed25519.Verify(trusted.PublicKey, []byte(signingInput), sigBytes) {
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
