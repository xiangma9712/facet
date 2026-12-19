package authz

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	authzv1 "github.com/xiangma9712/facet/gen/proto/facet/authz/v1"
	"github.com/xiangma9712/facet/pkg/auth"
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

// NewCoreInterceptor enforces Facet's Core security contract on every ConnectRPC invocation:
//  1. Default-Deny: procedures without an explicit (facet.authz.v1.rule) are rejected.
//  2. Unified Token Verification: verifies X-Facet-Internal-Token via Verifier.
//  3. Surface allow-list & Scope check: verifies token scopes and surface binding.
//  4. AI Agent Policy: enforces DENY or REQUIRE_CONFIRMATION for delegated AI agents.
//  5. Context Witness Guard: rejects responses if RESOURCE_CHECK_REQUIRED handlers forget authz.Require.
func NewCoreInterceptor(verifier *auth.Verifier, authorizer Authorizer, resolver RuleResolver) connect.UnaryInterceptorFunc {
	if resolver == nil {
		resolver = NewProtoRuleResolver()
	}
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			procedure := req.Spec().Procedure
			rule, ok := resolver.Resolve(procedure)
			if !ok {
				return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("default-deny: no facet.authz.v1.rule declared for %s", procedure))
			}

			if rule.GetPublic() {
				return next(ctx, req)
			}

			rawToken := req.Header().Get(auth.InternalTokenHeader)
			if rawToken == "" {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing internal token header"))
			}

			principal, err := verifier.Verify(rawToken)
			if err != nil {
				return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("internal token verification failed: %w", err))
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
					return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("surface %q is not allowed to call %s", principal.Surface, procedure))
				}
			}

			if scope := rule.GetScope(); scope != "" && !principal.HasScope(scope) {
				return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("token missing required scope %q for %s", scope, procedure))
			}

			if principal.IsAIAgent() {
				switch rule.GetAiAgentPolicy() {
				case authzv1.AIAgentPolicy_AI_AGENT_POLICY_DENY:
					return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("AI agents are denied from calling %s", procedure))
				case authzv1.AIAgentPolicy_AI_AGENT_POLICY_REQUIRE_CONFIRMATION:
					if !principal.HasAssurance(auth.AssuranceUserConfirmed) {
						return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("AI agent call to %s requires explicit user confirmation", procedure))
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
				return nil, err
			}

			if needsWitness && !WasChecked(ctx) {
				return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("authz witness violation: %s returned without calling authz.Require", procedure))
			}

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

// Helper for checking scope containment in generated code/tests.
func HasAllScopes(have []string, need ...string) bool {
	for _, n := range need {
		if !slices.Contains(have, n) {
			return false
		}
	}
	return true
}
