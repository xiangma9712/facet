package auth

import (
	"context"
	"net/http"

	"connectrpc.com/connect"
)

// EdgeIdentity is the unexchanged identity extracted by a Surface-specific AuthAdapter
// (e.g. Web session cookie, Mobile OAuth2 JWT, External API key, or MCP OAuth 2.1 token).
type EdgeIdentity struct {
	Subject       string
	Actor         *Actor
	TenantID      string
	GrantedScopes []string
	Assurances    []AssuranceLevel
}

// ExchangeOptions customizes a single token exchange operation.
type ExchangeOptions struct {
	// RequestedScopes optionally narrows scopes further for a specific operation.
	RequestedScopes []string
	// ExtraAssurances records edge-verified guarantees (e.g. MCP user confirmation).
	ExtraAssurances []AssuranceLevel
}

// AuthAdapter terminates surface-specific authentication at the BFF edge.
type AuthAdapter interface {
	Authenticate(ctx context.Context, r *http.Request) (*EdgeIdentity, error)
}

// AuthAdapterFunc adapts a plain function to AuthAdapter.
type AuthAdapterFunc func(ctx context.Context, r *http.Request) (*EdgeIdentity, error)

func (f AuthAdapterFunc) Authenticate(ctx context.Context, r *http.Request) (*EdgeIdentity, error) {
	return f(ctx, r)
}

// TokenExchanger exchanges an EdgeIdentity for a unified short-lived internal token.
// Implementations can sign locally (Ed25519/KMS) or delegate to an external RFC 8693 STS.
type TokenExchanger interface {
	Exchange(id *EdgeIdentity, opts ExchangeOptions) (token string, principal *Principal, err error)
}

// NewOutboundTokenInterceptor returns a Connect client interceptor that automatically
// forwards the exchanged internal token stored in ctx to downstream Core RPC calls.
func NewOutboundTokenInterceptor() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if token, ok := RawTokenFromContext(ctx); ok {
				req.Header().Set(InternalTokenHeader, token)
			}
			return next(ctx, req)
		}
	}
}
