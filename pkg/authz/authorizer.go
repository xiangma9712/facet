package authz

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"github.com/xiangma9712/facet/pkg/auth"
)

// Authorizer evaluates fine-grained resource-level authorization inside Core.
// Plug in OpenFGA, SpiceDB, Cedar, Casbin, or custom domain/SQL checks.
type Authorizer interface {
	Check(ctx context.Context, p *auth.Principal, resource string, action string) (bool, error)
}

// AuthorizerFunc adapts a function to Authorizer.
type AuthorizerFunc func(ctx context.Context, p *auth.Principal, resource string, action string) (bool, error)

func (f AuthorizerFunc) Check(ctx context.Context, p *auth.Principal, resource string, action string) (bool, error) {
	return f(ctx, p, resource, action)
}

type authorizerContextKey struct{}

// ContextWithAuthorizer attaches the Core Authorizer to ctx so handlers can call authz.Require.
func ContextWithAuthorizer(ctx context.Context, a Authorizer) context.Context {
	return context.WithValue(ctx, authorizerContextKey{}, a)
}

// AuthorizerFromContext retrieves the Core Authorizer from ctx.
func AuthorizerFromContext(ctx context.Context) (Authorizer, bool) {
	a, ok := ctx.Value(authorizerContextKey{}).(Authorizer)
	return a, ok && a != nil
}

// Require performs a fine-grained resource authorization check for the verified Principal
// in ctx and marks the Context Witness as satisfied.
func Require(ctx context.Context, resource string, action string) error {
	p, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("missing principal in context"))
	}
	a, ok := AuthorizerFromContext(ctx)
	if !ok {
		return connect.NewError(connect.CodeInternal, errors.New("missing authorizer in context"))
	}

	// Enforce intersection: token scopes AND resource-level authorization.
	if !p.HasScope(action) {
		MarkChecked(ctx)
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("token lacks scope %q", action))
	}

	allowed, err := a.Check(ctx, p, resource, action)
	if err != nil {
		return connect.NewError(connect.CodeInternal, fmt.Errorf("authorizer error: %w", err))
	}
	MarkChecked(ctx)
	if !allowed {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("principal %q denied %q on %q", p.Subject, action, resource))
	}
	return nil
}

// EvaluateCapabilities computes UI/surface capability flags (e.g. can_cancel, can_delete)
// using the exact same TokenScope ∩ CoreAuthorizer rule so BFFs never duplicate authz logic.
func EvaluateCapabilities(ctx context.Context, a Authorizer, resource string, actions []string) (map[string]bool, error) {
	p, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		return nil, errors.New("missing principal in context")
	}
	res := make(map[string]bool, len(actions))
	for _, act := range actions {
		if !p.HasScope(act) {
			res[act] = false
			continue
		}
		allowed, err := a.Check(ctx, p, resource, act)
		if err != nil {
			return nil, err
		}
		res[act] = allowed
	}
	return res, nil
}
