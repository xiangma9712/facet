package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// DefaultRotationInterval is the default automatic signing key rotation cadence (3 hours).
const DefaultRotationInterval = 3 * time.Hour

var ErrUnknownKID = errors.New("unknown key id (kid)")

// KeyProvider resolves a verification PublicKey by kid.
type KeyProvider interface {
	ResolveKey(ctx context.Context, kid string) (PublicKey, error)
}

// RotatingKeyManager manages an active signing key plus previous retained key(s)
// for zero-downtime automatic key rotation (defaulting to every 3 hours) and serves JWKS.
type RotatingKeyManager struct {
	alg         SigningAlgorithm
	interval    time.Duration
	retainCount int

	mu   sync.RWMutex
	keys []*SigningKey // keys[0] is active; keys[1:] are retained for overlap verification
}

// KeyManagerOption configures RotatingKeyManager.
type KeyManagerOption func(*RotatingKeyManager)

// WithAlgorithm selects the signing algorithm (AlgES384 default, or AlgMLDSA65 PQC opt-in).
func WithAlgorithm(alg SigningAlgorithm) KeyManagerOption {
	return func(m *RotatingKeyManager) {
		if alg != "" {
			m.alg = alg
		}
	}
}

// WithRotationInterval overrides the default 3-hour automatic rotation interval.
func WithRotationInterval(d time.Duration) KeyManagerOption {
	return func(m *RotatingKeyManager) {
		if d > 0 {
			m.interval = d
		}
	}
}

// WithRetainCount configures how many keys (active + previous) remain published in JWKS.
// Defaults to 2 (active + previous) so in-flight tokens stay valid across rotation boundaries.
func WithRetainCount(n int) KeyManagerOption {
	return func(m *RotatingKeyManager) {
		if n >= 1 {
			m.retainCount = n
		}
	}
}

// NewRotatingKeyManager creates a RotatingKeyManager initialized with a fresh signing key.
// Defaults: ES384 algorithm, 3-hour auto-rotation interval, 2 retained keys.
func NewRotatingKeyManager(opts ...KeyManagerOption) (*RotatingKeyManager, error) {
	m := &RotatingKeyManager{
		alg:         AlgES384,
		interval:    DefaultRotationInterval,
		retainCount: 2,
	}
	for _, opt := range opts {
		opt(m)
	}
	initial, err := GenerateSigningKey(m.alg)
	if err != nil {
		return nil, err
	}
	m.keys = []*SigningKey{initial}
	return m, nil
}

// StartAutoRotate launches a background goroutine that rotates the active signing key
// on the configured interval (3 hours by default) until ctx is canceled.
func (m *RotatingKeyManager) StartAutoRotate(ctx context.Context) {
	ticker := time.NewTicker(m.interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = m.Rotate()
			}
		}
	}()
}

// Rotate generates a fresh key with a new kid and promotes it to active while keeping
// prior keys up to retainCount for graceful overlap.
func (m *RotatingKeyManager) Rotate() (*SigningKey, error) {
	next, err := GenerateSigningKey(m.alg)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keys = append([]*SigningKey{next}, m.keys...)
	if len(m.keys) > m.retainCount {
		m.keys = m.keys[:m.retainCount]
	}
	return next, nil
}

// Current returns the active signing key.
func (m *RotatingKeyManager) Current() *SigningKey {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.keys[0]
}

// JWKS returns all currently active and retained public keys as a JWKSet.
func (m *RotatingKeyManager) JWKS() JWKSet {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]JWK, 0, len(m.keys))
	for _, k := range m.keys {
		out = append(out, k.JWK())
	}
	return JWKSet{Keys: out}
}

// JWKSHandler returns an http.Handler serving /.well-known/jwks.json for Core verifiers.
func (m *RotatingKeyManager) JWKSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_ = json.NewEncoder(w).Encode(m.JWKS())
	})
}

// ResolveKey lets RotatingKeyManager act directly as an in-process KeyProvider in tests.
func (m *RotatingKeyManager) ResolveKey(_ context.Context, kid string) (PublicKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, k := range m.keys {
		if k.KID == kid {
			return k.Public(), nil
		}
	}
	return PublicKey{}, fmt.Errorf("%w: %q", ErrUnknownKID, kid)
}

// RemoteJWKSProvider fetches and caches a BFF's rotating JWKS over HTTP.
// On an unknown kid (e.g. immediately after a 3-hour key rotation), it automatically
// refreshes the JWKS subject to a minimum refresh cooldown to prevent DoS amplification.
type RemoteJWKSProvider struct {
	URL             string
	HTTPClient      *http.Client
	CacheTTL        time.Duration
	RefreshCooldown time.Duration

	mu          sync.RWMutex
	keys        map[string]PublicKey
	lastFetched time.Time
}

func NewRemoteJWKSProvider(url string, client *http.Client) *RemoteJWKSProvider {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &RemoteJWKSProvider{
		URL:             url,
		HTTPClient:      client,
		CacheTTL:        5 * time.Minute,
		RefreshCooldown: 500 * time.Millisecond,
		keys:            make(map[string]PublicKey),
	}
}

// Warmup fetches the remote JWKS eagerly during service startup to avoid cold-start failures.
func (p *RemoteJWKSProvider) Warmup(ctx context.Context) error {
	return p.refresh(ctx)
}

// Ready reports whether at least one valid public key is currently cached (useful for /readyz probes).
func (p *RemoteJWKSProvider) Ready() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.keys) > 0
}

func (p *RemoteJWKSProvider) ResolveKey(ctx context.Context, kid string) (PublicKey, error) {
	now := time.Now()
	p.mu.RLock()
	pk, found := p.keys[kid]
	fresh := now.Sub(p.lastFetched) < p.CacheTTL
	p.mu.RUnlock()

	if found && fresh {
		return pk, nil
	}

	if err := p.refresh(ctx); err != nil {
		if found {
			// Serve stale cached key if JWKS endpoint is momentarily unreachable.
			return pk, nil
		}
		return PublicKey{}, err
	}

	p.mu.RLock()
	pk, found = p.keys[kid]
	p.mu.RUnlock()
	if !found {
		return PublicKey{}, fmt.Errorf("%w: %q", ErrUnknownKID, kid)
	}
	return pk, nil
}

func (p *RemoteJWKSProvider) refresh(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.lastFetched.IsZero() && time.Since(p.lastFetched) < p.RefreshCooldown {
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return err
	}
	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch jwks %s: %w", p.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch jwks %s: status %d", p.URL, resp.StatusCode)
	}

	var set JWKSet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return fmt.Errorf("decode jwks %s: %w", p.URL, err)
	}

	parsed := make(map[string]PublicKey, len(set.Keys))
	for _, j := range set.Keys {
		pk, err := ParseJWK(j)
		if err != nil {
			continue
		}
		parsed[pk.KID] = pk
	}
	p.keys = parsed
	p.lastFetched = time.Now()
	return nil
}
