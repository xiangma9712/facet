package authz

import (
	"context"
	"errors"
	"net/http"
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

// PrincipalExtractor resolves a verified *auth.Principal from an existing authentication
// mechanism (e.g. Envoy/SPIFFE headers, OIDC middleware, or mTLS peer identity) without
// requiring Facet's reference internal token verifier.
type PrincipalExtractor func(ctx context.Context, header http.Header) (*auth.Principal, error)

type coreConfig struct {
	auditSink          AuditSink
	principalExtractor PrincipalExtractor
}

// CoreOption configures NewCoreInterceptor and NewEngine.
type CoreOption func(*coreConfig)

// WithAuditSink attaches a cross-surface AuditSink to record every Core RPC decision.
func WithAuditSink(sink AuditSink) CoreOption {
	return func(c *coreConfig) {
		c.auditSink = sink
	}
}

// WithPrincipalExtractor plugs a custom PrincipalExtractor into NewCoreInterceptor or NewEngine,
// allowing teams with existing auth stacks (SPIFFE/Envoy/OIDC/mTLS) to adopt Level 2
// Core authorization guards (Default-Deny, Scope, AI Policy, Witness Guard, AuditSink)
// without adopting Facet's internal token format.
func WithPrincipalExtractor(fn PrincipalExtractor) CoreOption {
	return func(c *coreConfig) {
		c.principalExtractor = fn
	}
}

// NewCoreInterceptorWithExtractor builds a Core Connect interceptor backed solely by extractor,
// without requiring an *auth.Verifier or Facet-issued signing keys.
func NewCoreInterceptorWithExtractor(extractor PrincipalExtractor, authorizer Authorizer, resolver RuleResolver, opts ...CoreOption) connect.UnaryInterceptorFunc {
	allOpts := make([]CoreOption, 0, len(opts)+1)
	allOpts = append(allOpts, WithPrincipalExtractor(extractor))
	allOpts = append(allOpts, opts...)
	return NewCoreInterceptor(nil, authorizer, resolver, allOpts...)
}

// NewCoreInterceptor enforces Facet's Core security contract on every Connect/gRPC invocation.
func NewCoreInterceptor(verifier *auth.Verifier, authorizer Authorizer, resolver RuleResolver, opts ...CoreOption) connect.UnaryInterceptorFunc {
	engine := NewEngine(verifier, authorizer, resolver, opts...)

	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			resp, err := engine.Invoke(ctx, req.Spec().Procedure, req.Header(), func(nextCtx context.Context) (any, error) {
				return next(nextCtx, req)
			})
			if err != nil {
				return nil, toConnectError(err)
			}
			cResp, _ := resp.(connect.AnyResponse)
			return cResp, nil
		}
	}
}

func toConnectError(err error) error {
	ae, ok := errors.AsType[*Error](err)
	if !ok {
		return err
	}
	switch ae.Code {
	case CodeUnauthenticated:
		return connect.NewError(connect.CodeUnauthenticated, ae.Err)
	case CodePermissionDenied:
		return connect.NewError(connect.CodePermissionDenied, ae.Err)
	default:
		return connect.NewError(connect.CodeInternal, ae.Err)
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
