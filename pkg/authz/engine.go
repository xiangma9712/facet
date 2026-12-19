package authz

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"connectrpc.com/connect"
	authzv1 "github.com/xiangma9712/facet/gen/proto/facet/authz/v1"
	"github.com/xiangma9712/facet/pkg/auth"
	"github.com/xiangma9712/facet/pkg/tracectx"
)

// ErrorCode identifies transport-agnostic Core authorization errors.
type ErrorCode string

const (
	CodeUnauthenticated  ErrorCode = "unauthenticated"
	CodePermissionDenied ErrorCode = "permission_denied"
	CodeInternal         ErrorCode = "internal"
)

// Error is returned by Engine.Invoke for policy, authentication, and witness violations.
// Transport adapters (Connect, google.golang.org/grpc) map Error.Code to native status codes.
type Error struct {
	Code ErrorCode
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func newAuthzError(code ErrorCode, err error) *Error {
	return &Error{Code: code, Err: err}
}

// Engine enforces Facet's transport-agnostic Core security contract:
//  1. W3C Trace Context extraction
//  2. Default-Deny for RPCs without (facet.authz.v1.rule)
//  3. Principal resolution (PrincipalExtractor or X-Facet-Internal-Token Verifier)
//  4. Surface allow-list, required Scope, and AI Agent Policy enforcement
//  5. Context Witness Guard for RESOURCE_CHECK_REQUIRED handlers
//  6. Uniform AuditSink emission
type Engine struct {
	verifier   *auth.Verifier
	authorizer Authorizer
	resolver   RuleResolver
	cfg        coreConfig
}

// NewEngine constructs a transport-agnostic Core authorization Engine.
func NewEngine(verifier *auth.Verifier, authorizer Authorizer, resolver RuleResolver, opts ...CoreOption) *Engine {
	if resolver == nil {
		resolver = NewProtoRuleResolver()
	}
	var cfg coreConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	return &Engine{
		verifier:   verifier,
		authorizer: authorizer,
		resolver:   resolver,
		cfg:        cfg,
	}
}

// Invoke runs the full Core security contract around next for a single RPC invocation.
func (e *Engine) Invoke(ctx context.Context, procedure string, header http.Header, next func(context.Context) (any, error)) (any, error) {
	start := time.Now()
	ctx, spanCtx := tracectx.ExtractHeaders(ctx, header)

	var principal *auth.Principal
	record := func(err error) {
		if e.cfg.auditSink == nil {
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
			if ae, ok := errors.AsType[*Error](err); ok {
				evt.ErrorCode = string(ae.Code)
			} else if ce, ok := errors.AsType[*connect.Error](err); ok {
				evt.ErrorCode = ce.Code().String()
			} else {
				evt.ErrorCode = "unknown"
			}
		}
		e.cfg.auditSink.Record(ctx, evt)
	}

	rule, ok := e.resolver.Resolve(procedure)
	if !ok {
		err := newAuthzError(CodePermissionDenied, fmt.Errorf("default-deny: no facet.authz.v1.rule declared for %s", procedure))
		record(err)
		return nil, err
	}

	if rule.GetPublic() {
		resp, err := next(ctx)
		record(err)
		return resp, err
	}

	var err error
	if e.cfg.principalExtractor != nil {
		principal, err = e.cfg.principalExtractor(ctx, header)
		if err != nil || principal == nil {
			if err == nil {
				err = errors.New("principal extractor returned nil principal")
			}
			aErr := newAuthzError(CodeUnauthenticated, fmt.Errorf("principal extraction failed: %w", err))
			record(aErr)
			return nil, aErr
		}
	} else {
		rawToken := header.Get(auth.InternalTokenHeader)
		if rawToken == "" {
			aErr := newAuthzError(CodeUnauthenticated, errors.New("missing internal token header"))
			record(aErr)
			return nil, aErr
		}
		if e.verifier == nil {
			aErr := newAuthzError(CodeUnauthenticated, errors.New("no token verifier or principal extractor configured"))
			record(aErr)
			return nil, aErr
		}
		principal, err = e.verifier.VerifyContext(ctx, rawToken)
		if err != nil {
			aErr := newAuthzError(CodeUnauthenticated, fmt.Errorf("internal token verification failed: %w", err))
			record(aErr)
			return nil, aErr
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
			aErr := newAuthzError(CodePermissionDenied, fmt.Errorf("surface %q is not allowed to call %s", principal.Surface, procedure))
			record(aErr)
			return nil, aErr
		}
	}

	if scope := rule.GetScope(); scope != "" && !principal.HasScope(scope) {
		aErr := newAuthzError(CodePermissionDenied, fmt.Errorf("token missing required scope %q for %s", scope, procedure))
		record(aErr)
		return nil, aErr
	}

	if principal.IsAIAgent() {
		switch rule.GetAiAgentPolicy() {
		case authzv1.AIAgentPolicy_AI_AGENT_POLICY_DENY:
			aErr := newAuthzError(CodePermissionDenied, fmt.Errorf("AI agents are denied from calling %s", procedure))
			record(aErr)
			return nil, aErr
		case authzv1.AIAgentPolicy_AI_AGENT_POLICY_REQUIRE_CONFIRMATION:
			if !principal.HasAssurance(auth.AssuranceUserConfirmed) {
				aErr := newAuthzError(CodePermissionDenied, fmt.Errorf("AI agent call to %s requires explicit user confirmation", procedure))
				record(aErr)
				return nil, aErr
			}
		}
	}

	ctx = auth.ContextWithPrincipal(ctx, principal)
	ctx = ContextWithAuthorizer(ctx, e.authorizer)
	needsWitness := rule.GetResourceCheck() == authzv1.ResourceCheck_RESOURCE_CHECK_REQUIRED
	if needsWitness {
		ctx = WithWitness(ctx)
	}

	resp, err := next(ctx)
	if err != nil {
		record(err)
		return nil, err
	}

	if needsWitness && !WasChecked(ctx) {
		aErr := newAuthzError(CodeInternal, fmt.Errorf("authz witness violation: %s returned without calling authz.Require", procedure))
		record(aErr)
		return nil, aErr
	}

	record(nil)
	return resp, nil
}
