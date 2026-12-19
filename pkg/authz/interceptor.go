package authz

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	authzv1 "github.com/xiangma9712/facet/gen/proto/facet/authz/v1"
	"github.com/xiangma9712/facet/pkg/auth"
	"github.com/xiangma9712/facet/pkg/tracectx"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// RuleResolver looks up the Core AuthzRule declared for a Connect/gRPC procedure path
// (e.g. "/examples.commerce.v1.OrderService/GetOrder").
type RuleResolver interface {
	Resolve(procedure string) (*authzv1.AuthzRule, bool)
}

// ProtoRuleResolver resolves facet.authz.v1.rule options directly from compiled protobuf descriptors.
type ProtoRuleResolver struct {
	files *protoregistry.Files
}

// NewProtoRuleResolver returns a RuleResolver backed by protoregistry.GlobalFiles.
func NewProtoRuleResolver() *ProtoRuleResolver {
	return &ProtoRuleResolver{files: protoregistry.GlobalFiles}
}

// Resolve translates "/pkg.Service/Method" into "pkg.Service.Method" and extracts (facet.authz.v1.rule).
func (r *ProtoRuleResolver) Resolve(procedure string) (*authzv1.AuthzRule, bool) {
	trimmed := strings.TrimPrefix(procedure, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 {
		return nil, false
	}
	fullName := protoreflect.FullName(parts[0] + "." + parts[1])
	desc, err := r.files.FindDescriptorByName(fullName)
	if err != nil {
		return nil, false
	}
	md, ok := desc.(protoreflect.MethodDescriptor)
	if !ok {
		return nil, false
	}
	ext := proto.GetExtension(md.Options(), authzv1.E_Rule)
	rule, ok := ext.(*authzv1.AuthzRule)
	if !ok || rule == nil {
		return nil, false
	}
	return rule, true
}

// MapRuleResolver is a simple in-memory RuleResolver useful in tests or non-descriptor setups.
type MapRuleResolver map[string]*authzv1.AuthzRule

func (m MapRuleResolver) Resolve(procedure string) (*authzv1.AuthzRule, bool) {
	r, ok := m[procedure]
	return r, ok && r != nil
}

// PrincipalExtractor resolves a verified *auth.Principal from an existing authentication
// mechanism (e.g. Envoy/SPIFFE headers, OIDC middleware, or mTLS peer identity) without
// requiring Facet's reference internal token verifier.
type PrincipalExtractor func(ctx context.Context, header http.Header) (*auth.Principal, error)

type coreConfig struct {
	auditSink          AuditSink
	principalExtractor PrincipalExtractor
}

// CoreOption configures NewCoreInterceptor.
type CoreOption func(*coreConfig)

// WithAuditSink attaches a cross-surface AuditSink to record every Core RPC decision.
func WithAuditSink(sink AuditSink) CoreOption {
	return func(c *coreConfig) {
		c.auditSink = sink
	}
}

// WithPrincipalExtractor plugs a custom PrincipalExtractor into NewCoreInterceptor,
// allowing teams with existing auth stacks (SPIFFE/Envoy/OIDC/mTLS) to adopt Level 2
// Core authorization guards (Default-Deny, Scope, AI Policy, Witness Guard, AuditSink)
// without adopting Facet's internal token format.
func WithPrincipalExtractor(fn PrincipalExtractor) CoreOption {
	return func(c *coreConfig) {
		c.principalExtractor = fn
	}
}

// NewCoreInterceptorWithExtractor builds a Core interceptor backed solely by extractor,
// without requiring an *auth.Verifier or Facet-issued signing keys.
func NewCoreInterceptorWithExtractor(extractor PrincipalExtractor, authorizer Authorizer, resolver RuleResolver, opts ...CoreOption) connect.UnaryInterceptorFunc {
	allOpts := make([]CoreOption, 0, len(opts)+1)
	allOpts = append(allOpts, WithPrincipalExtractor(extractor))
	allOpts = append(allOpts, opts...)
	return NewCoreInterceptor(nil, authorizer, resolver, allOpts...)
}

// NewCoreInterceptor enforces Facet's Core security contract on every gRPC/Connect invocation:
//  1. Default-Deny: procedures without an explicit (facet.authz.v1.rule) are rejected.
//  2. Principal Resolution: uses PrincipalExtractor when configured, otherwise verifies X-Facet-Internal-Token via Verifier.
//  3. Surface allow-list & Scope check: verifies token scopes and surface binding.
//  4. AI Agent Policy: enforces DENY or REQUIRE_CONFIRMATION for delegated AI agents.
//  5. Context Witness Guard: rejects responses if RESOURCE_CHECK_REQUIRED handlers forget authz.Require.
//  6. Uniform Audit Emission: records AuditEvent with subject, actor, surface, tenant, jti, and decision.
func NewCoreInterceptor(verifier *auth.Verifier, authorizer Authorizer, resolver RuleResolver, opts ...CoreOption) connect.UnaryInterceptorFunc {
	if resolver == nil {
		resolver = NewProtoRuleResolver()
	}
	var cfg coreConfig
	for _, opt := range opts {
		opt(&cfg)
	}

	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			start := time.Now()
			procedure := req.Spec().Procedure
			ctx, spanCtx := tracectx.ExtractHeaders(ctx, req.Header())

			var principal *auth.Principal
			record := func(err error) {
				if cfg.auditSink == nil {
					return
				}
				evt := AuditEvent{
					Timestamp:    start.UTC(),
					TraceID:      spanCtx.TraceID,
					SpanID:       spanCtx.SpanID,
					ParentSpanID: spanCtx.ParentSpanID,
					Procedure:    procedure,
					Allowed:      err == nil,
					Duration:     time.Since(start),
				}
				if principal != nil {
					evt.Surface = principal.Surface
					evt.Subject = principal.Subject
					evt.TenantID = principal.TenantID
					evt.TokenID = principal.TokenID
					if principal.Actor != nil {
						evt.ActorID = principal.Actor.ID
						evt.ActorKind = principal.Actor.Kind
					}
				}
				if err != nil {
					evt.ErrorCode = connect.CodeOf(err).String()
				}
				cfg.auditSink.Record(ctx, evt)
			}

			rule, ok := resolver.Resolve(procedure)
			if !ok {
				err := connect.NewError(connect.CodePermissionDenied, fmt.Errorf("default-deny: no facet.authz.v1.rule declared for %s", procedure))
				record(err)
				return nil, err
			}

			if rule.GetPublic() {
				resp, err := next(ctx, req)
				record(err)
				return resp, err
			}

			var err error
			if cfg.principalExtractor != nil {
				principal, err = cfg.principalExtractor(ctx, req.Header())
				if err != nil || principal == nil {
					if err == nil {
						err = errors.New("principal extractor returned nil principal")
					}
					cErr := connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("principal extraction failed: %w", err))
					record(cErr)
					return nil, cErr
				}
			} else {
				rawToken := req.Header().Get(auth.InternalTokenHeader)
				if rawToken == "" {
					err := connect.NewError(connect.CodeUnauthenticated, errors.New("missing internal token header"))
					record(err)
					return nil, err
				}
				if verifier == nil {
					err := connect.NewError(connect.CodeUnauthenticated, errors.New("no token verifier or principal extractor configured"))
					record(err)
					return nil, err
				}
				principal, err = verifier.VerifyContext(ctx, rawToken)
				if err != nil {
					cErr := connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("internal token verification failed: %w", err))
					record(cErr)
					return nil, cErr
				}
			}

			if len(rule.GetAllowedSurfaces()) > 0 {
				allowed := false
				for _, s := range rule.GetAllowedSurfaces() {
					if protoSurfaceToAuth(s) == principal.Surface {
						allowed = true
						break
					}
				}
				if !allowed {
					cErr := connect.NewError(connect.CodePermissionDenied, fmt.Errorf("surface %q is not allowed to call %s", principal.Surface, procedure))
					record(cErr)
					return nil, cErr
				}
			}

			if scope := rule.GetScope(); scope != "" && !principal.HasScope(scope) {
				cErr := connect.NewError(connect.CodePermissionDenied, fmt.Errorf("token missing required scope %q for %s", scope, procedure))
				record(cErr)
				return nil, cErr
			}

			if principal.IsAIAgent() {
				switch rule.GetAiAgentPolicy() {
				case authzv1.AIAgentPolicy_AI_AGENT_POLICY_DENY:
					cErr := connect.NewError(connect.CodePermissionDenied, fmt.Errorf("AI agents are denied from calling %s", procedure))
					record(cErr)
					return nil, cErr
				case authzv1.AIAgentPolicy_AI_AGENT_POLICY_REQUIRE_CONFIRMATION:
					if !principal.HasAssurance(auth.AssuranceUserConfirmed) {
						cErr := connect.NewError(connect.CodePermissionDenied, fmt.Errorf("AI agent call to %s requires explicit user confirmation", procedure))
						record(cErr)
						return nil, cErr
					}
				}
			}

			ctx = auth.ContextWithPrincipal(ctx, principal)
			ctx = ContextWithAuthorizer(ctx, authorizer)
			needsWitness := rule.GetResourceCheck() == authzv1.ResourceCheck_RESOURCE_CHECK_REQUIRED
			if needsWitness {
				ctx = WithWitness(ctx)
			}

			resp, err := next(ctx, req)
			if err != nil {
				record(err)
				return nil, err
			}

			if needsWitness && !WasChecked(ctx) {
				cErr := connect.NewError(connect.CodeInternal, fmt.Errorf("authz witness violation: %s returned without calling authz.Require", procedure))
				record(cErr)
				return nil, cErr
			}

			record(nil)
			return resp, nil
		}
	}
}

func protoSurfaceToAuth(s authzv1.Surface) auth.Surface {
	switch s {
	case authzv1.Surface_SURFACE_WEB:
		return auth.SurfaceWeb
	case authzv1.Surface_SURFACE_MOBILE:
		return auth.SurfaceMobile
	case authzv1.Surface_SURFACE_MCP:
		return auth.SurfaceMCP
	case authzv1.Surface_SURFACE_EXTERNAL:
		return auth.SurfaceExternal
	case authzv1.Surface_SURFACE_INTERNAL:
		return auth.SurfaceInternal
	default:
		return ""
	}
}

func HasAllScopes(have []string, need ...string) bool {
	for _, n := range need {
		if !slices.Contains(have, n) {
			return false
		}
	}
	return true
}
