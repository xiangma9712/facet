package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	ErrConfirmationRequired = errors.New("user confirmation token required")
	ErrConfirmationInvalid  = errors.New("invalid user confirmation token")
	ErrConfirmationReplayed = errors.New("user confirmation token already used")
)

// ConfirmationRequest holds the context verified before promoting AssuranceUserConfirmed.
type ConfirmationRequest struct {
	HTTPRequest       *http.Request
	Identity          *EdgeIdentity
	ToolName          string
	RawArgs           json.RawMessage
	ConfirmationToken string
}

// ConfirmationVerifier verifies out-of-band or host-signed human confirmation
// before the edge promotes AssuranceUserConfirmed into the exchanged internal token.
type ConfirmationVerifier interface {
	VerifyConfirmation(ctx context.Context, req ConfirmationRequest) error
}

// ConfirmationVerifierFunc adapts a function to ConfirmationVerifier.
type ConfirmationVerifierFunc func(ctx context.Context, req ConfirmationRequest) error

func (f ConfirmationVerifierFunc) VerifyConfirmation(ctx context.Context, req ConfirmationRequest) error {
	return f(ctx, req)
}

// NonceStore tracks consumed confirmation ticket JTIs to guarantee one-time use
// for non-idempotent destructive actions (e.g. refunds, charges, order cancellation).
type NonceStore interface {
	// Consume atomically records jti until expiresAt.
	// It returns (true, nil) on first use and (false, nil) if jti was already consumed.
	Consume(ctx context.Context, jti string, expiresAt time.Time) (bool, error)
}

// InMemoryNonceStore is a thread-safe in-memory NonceStore suitable for single-instance
// deployments and tests. For multi-replica BFFs, plug in a Redis/DB-backed NonceStore.
type InMemoryNonceStore struct {
	mu   sync.Mutex
	seen map[string]time.Time
	now  func() time.Time
}

func NewInMemoryNonceStore() *InMemoryNonceStore {
	return &InMemoryNonceStore{
		seen: make(map[string]time.Time),
		now:  time.Now,
	}
}

func (s *InMemoryNonceStore) Consume(_ context.Context, jti string, expiresAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	for k, exp := range s.seen {
		if exp.Before(now) {
			delete(s.seen, k)
		}
	}
	if _, exists := s.seen[jti]; exists {
		return false, nil
	}
	s.seen[jti] = expiresAt.UTC()
	return true, nil
}

// ConfirmationClaims binds a host/IdP-issued confirmation ticket to a specific
// subject, tool name, canonical arguments digest, unique jti, and short expiration.
type ConfirmationClaims struct {
	JTI       string `json:"jti"`
	Subject   string `json:"sub"`
	ToolName  string `json:"tool"`
	ArgsHash  string `json:"args_sha256"`
	ExpiresAt int64  `json:"exp"`
}

// CanonicalArgsHash computes a deterministic SHA-256 digest of JSON tool arguments.
func CanonicalArgsHash(rawArgs json.RawMessage) (string, error) {
	var normalized any
	if len(rawArgs) == 0 {
		normalized = map[string]any{}
	} else if err := json.Unmarshal(rawArgs, &normalized); err != nil {
		return "", fmt.Errorf("canonicalize args: %w", err)
	}
	canon, err := json.Marshal(normalized)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// SignedConfirmationTicket verifies ES384 or ML-DSA-65 signed confirmation tickets
// resolved via KeyProvider (supporting kid + key rotation) and optional one-time NonceStore.
type SignedConfirmationTicket struct {
	KeyProvider KeyProvider
	NonceStore  NonceStore
	Now         func() time.Time
}

// MintConfirmationTicket signs a short-lived one-time confirmation ticket using the active key
// from keys (ES384 default or ML-DSA-65 PQC opt-in).
func MintConfirmationTicket(keys *RotatingKeyManager, subject, toolName string, rawArgs json.RawMessage, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	k := keys.Current()
	if k == nil {
		return "", errors.New("no active confirmation signing key")
	}
	hash, err := CanonicalArgsHash(rawArgs)
	if err != nil {
		return "", err
	}
	jti, err := randomHex(12)
	if err != nil {
		return "", err
	}
	hdrBytes, err := json.Marshal(jwtHeader{Alg: k.Alg, Typ: "JWT", Kid: k.KID})
	if err != nil {
		return "", err
	}
	claims := ConfirmationClaims{
		JTI:       jti,
		Subject:   subject,
		ToolName:  toolName,
		ArgsHash:  hash,
		ExpiresAt: time.Now().UTC().Add(ttl).Unix(),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig, err := k.Sign([]byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyConfirmation validates the kid/alg, signature, expiration, subject, tool name,
// arguments digest, and optional one-time NonceStore consumption.
func (v *SignedConfirmationTicket) VerifyConfirmation(ctx context.Context, req ConfirmationRequest) error {
	if req.ConfirmationToken == "" {
		return ErrConfirmationRequired
	}
	parts := strings.Split(req.ConfirmationToken, ".")
	if len(parts) != 3 {
		return fmt.Errorf("%w: malformed ticket", ErrConfirmationInvalid)
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("%w: bad header encoding", ErrConfirmationInvalid)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Kid == "" {
		return fmt.Errorf("%w: bad header", ErrConfirmationInvalid)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("%w: bad payload encoding", ErrConfirmationInvalid)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("%w: bad signature encoding", ErrConfirmationInvalid)
	}
	if v.KeyProvider == nil {
		return fmt.Errorf("%w: missing key provider", ErrConfirmationInvalid)
	}
	pk, err := v.KeyProvider.ResolveKey(ctx, hdr.Kid)
	if err != nil || pk.Alg != hdr.Alg {
		return fmt.Errorf("%w: unknown or mismatched key %q", ErrConfirmationInvalid, hdr.Kid)
	}
	signingInput := parts[0] + "." + parts[1]
	if !pk.Verify([]byte(signingInput), sigBytes) {
		return fmt.Errorf("%w: invalid signature", ErrConfirmationInvalid)
	}

	var claims ConfirmationClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return fmt.Errorf("%w: bad claims json", ErrConfirmationInvalid)
	}

	nowFn := v.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if claims.ExpiresAt < nowFn().UTC().Unix() {
		return fmt.Errorf("%w: ticket expired", ErrConfirmationInvalid)
	}
	if req.Identity == nil || claims.Subject != req.Identity.Subject {
		return fmt.Errorf("%w: subject mismatch", ErrConfirmationInvalid)
	}
	if claims.ToolName != req.ToolName {
		return fmt.Errorf("%w: tool mismatch (%q != %q)", ErrConfirmationInvalid, claims.ToolName, req.ToolName)
	}
	expectedHash, err := CanonicalArgsHash(req.RawArgs)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrConfirmationInvalid, err)
	}
	if claims.ArgsHash != expectedHash {
		return fmt.Errorf("%w: arguments tampered (hash mismatch)", ErrConfirmationInvalid)
	}
	if v.NonceStore != nil {
		if claims.JTI == "" {
			return fmt.Errorf("%w: missing jti for replay protection", ErrConfirmationInvalid)
		}
		ok, err := v.NonceStore.Consume(ctx, claims.JTI, time.Unix(claims.ExpiresAt, 0))
		if err != nil {
			return fmt.Errorf("%w: nonce store error: %v", ErrConfirmationInvalid, err)
		}
		if !ok {
			return ErrConfirmationReplayed
		}
	}
	return nil
}
