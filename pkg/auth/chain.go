package auth

import (
	"context"
	"errors"
	"net/http"
)

// ChainOption customizes ChainAdapters behavior.
type ChainOption func(*chainAdapter)

// WithFallbackChallenge sets a ChallengeError returned when no adapter in the chain
// finds credentials (useful for returning WWW-Authenticate on unauthenticated requests).
func WithFallbackChallenge(err *ChallengeError) ChainOption {
	return func(c *chainAdapter) {
		c.fallbackErr = err
	}
}

type chainAdapter struct {
	adapters    []AuthAdapter
	fallbackErr error
}

// ChainAdapters composes multiple surface AuthAdapters in order (for example,
// API Key + OAuth2 Bearer on an External API).
//
// An adapter returning ErrNoCredentials passes control to the next adapter.
// Any other error (such as an invalid/expired token) stops the chain immediately
// so bad credentials never silently fall through.
func ChainAdapters(adapters []AuthAdapter, opts ...ChainOption) AuthAdapter {
	c := &chainAdapter{
		adapters:    adapters,
		fallbackErr: ErrUnauthenticated,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func (c *chainAdapter) Authenticate(ctx context.Context, r *http.Request) (*EdgeIdentity, error) {
	for _, a := range c.adapters {
		if a == nil {
			continue
		}
		id, err := a.Authenticate(ctx, r)
		if err == nil {
			return id, nil
		}
		if errors.Is(err, ErrNoCredentials) {
			continue
		}
		return nil, err
	}
	return nil, c.fallbackErr
}
