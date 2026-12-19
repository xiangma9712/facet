package auth

import (
	"context"
	"slices"
)

// Surface identifies the edge entry point that originated a request.
type Surface string

const (
	SurfaceWeb      Surface = "web"
	SurfaceMobile   Surface = "mobile"
	SurfaceMCP      Surface = "mcp"
	SurfaceExternal Surface = "external"
	SurfaceInternal Surface = "internal"
)

// ActorKind distinguishes direct human actions from delegated agents, apps, or services.
type ActorKind string

const (
	ActorKindHuman    ActorKind = "human"
	ActorKindAIAgent  ActorKind = "ai_agent"
	ActorKindOAuthApp ActorKind = "oauth_app"
	ActorKindService  ActorKind = "service"
)

// AssuranceLevel records edge-verified security guarantees (e.g. MFA or explicit user confirmation).
type AssuranceLevel string

const (
	AssuranceStandard      AssuranceLevel = "standard"
	AssuranceMFA           AssuranceLevel = "mfa"
	AssuranceUserConfirmed AssuranceLevel = "user_confirmed"
)

// Actor represents the acting party in a delegation chain (RFC 8693 `act` claim).
type Actor struct {
	ID       string    `json:"id"`
	Kind     ActorKind `json:"kind"`
	ClientID string    `json:"client_id,omitempty"`
	Parent   *Actor    `json:"parent,omitempty"`
}

// Principal is the unified identity context verified by all Core services regardless of Surface.
type Principal struct {
	Subject    string           `json:"sub"`
	Actor      *Actor           `json:"act,omitempty"`
	TenantID   string           `json:"tenant_id,omitempty"`
	Surface    Surface          `json:"surface"`
	Scopes     []string         `json:"scopes"`
	Assurances []AssuranceLevel `json:"assurances,omitempty"`
	TokenID    string           `json:"jti"`
	Issuer     string           `json:"iss"`
	Audience   string           `json:"aud,omitempty"`
	IssuedAt   int64            `json:"iat"`
	ExpiresAt  int64            `json:"exp"`
}

// HasScope reports whether the principal's attenuated token grants the given scope.
func (p *Principal) HasScope(scope string) bool {
	if p == nil {
		return false
	}
	return slices.Contains(p.Scopes, scope)
}

// HasAssurance reports whether the principal carries the given verification assurance.
func (p *Principal) HasAssurance(level AssuranceLevel) bool {
	if p == nil {
		return false
	}
	return slices.Contains(p.Assurances, level)
}

// IsAIAgent reports whether the current actor (or any actor in the delegation chain) is an AI agent.
func (p *Principal) IsAIAgent() bool {
	if p == nil {
		return false
	}
	for a := p.Actor; a != nil; a = a.Parent {
		if a.Kind == ActorKindAIAgent {
			return true
		}
	}
	return false
}

type principalContextKey struct{}
type rawTokenContextKey struct{}

// ContextWithPrincipal attaches a verified Principal to ctx.
func ContextWithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p)
}

// PrincipalFromContext retrieves the verified Principal from ctx.
func PrincipalFromContext(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(principalContextKey{}).(*Principal)
	return p, ok && p != nil
}

// ContextWithRawToken attaches the signed internal token string for BFF->Core propagation.
func ContextWithRawToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, rawTokenContextKey{}, token)
}

// RawTokenFromContext retrieves the signed internal token string from ctx.
func RawTokenFromContext(ctx context.Context) (string, bool) {
	t, ok := ctx.Value(rawTokenContextKey{}).(string)
	return t, ok && t != ""
}
