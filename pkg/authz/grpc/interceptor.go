package authzgrpc

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	"github.com/xiangma9712/facet/pkg/auth"
	"github.com/xiangma9712/facet/pkg/authz"
	"github.com/xiangma9712/facet/pkg/tracectx"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// NewUnaryServerInterceptor returns a standard google.golang.org/grpc UnaryServerInterceptor
// enforcing Facet's full Core security contract via authz.Engine (Default-Deny, internal token
// verification, Scope, Surface allow-list, AI Agent Policy, Context Witness Guard, and AuditSink).
func NewUnaryServerInterceptor(verifier *auth.Verifier, authorizer authz.Authorizer, resolver authz.RuleResolver, opts ...authz.CoreOption) grpc.UnaryServerInterceptor {
	engine := authz.NewEngine(verifier, authorizer, resolver, opts...)
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		hdr := metadataToHeader(ctx)
		resp, err := engine.Invoke(ctx, info.FullMethod, hdr, func(nextCtx context.Context) (any, error) {
			return handler(nextCtx, req)
		})
		if err != nil {
			return nil, toGRPCError(err)
		}
		return resp, nil
	}
}

// NewUnaryServerInterceptorWithExtractor returns a standard google.golang.org/grpc
// UnaryServerInterceptor backed solely by extractor (SPIFFE/Envoy/mTLS/OIDC), without
// requiring an *auth.Verifier or Facet-issued signing keys.
func NewUnaryServerInterceptorWithExtractor(extractor authz.PrincipalExtractor, authorizer authz.Authorizer, resolver authz.RuleResolver, opts ...authz.CoreOption) grpc.UnaryServerInterceptor {
	allOpts := make([]authz.CoreOption, 0, len(opts)+1)
	allOpts = append(allOpts, authz.WithPrincipalExtractor(extractor))
	allOpts = append(allOpts, opts...)
	return NewUnaryServerInterceptor(nil, authorizer, resolver, allOpts...)
}

// NewUnaryClientInterceptor returns a standard google.golang.org/grpc UnaryClientInterceptor
// that propagates a child W3C Trace Context span and (when present in ctx) the short-lived
// internal token header via outgoing gRPC metadata.
func NewUnaryClientInterceptor() grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		ctx, sc := tracectx.StartSpan(ctx)
		pairs := make([]string, 0, 6)
		pairs = append(pairs, tracectx.TraceparentHeader, sc.Traceparent())
		if sc.TraceState != "" {
			pairs = append(pairs, tracectx.TracestateHeader, sc.TraceState)
		}
		if tok, ok := auth.RawTokenFromContext(ctx); ok && tok != "" {
			pairs = append(pairs, strings.ToLower(auth.InternalTokenHeader), tok)
		}
		ctx = metadata.AppendToOutgoingContext(ctx, pairs...)
		return invoker(ctx, method, req, reply, cc, opts...)
	}
}

func metadataToHeader(ctx context.Context) http.Header {
	hdr := make(http.Header)
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return hdr
	}
	for k, vals := range md {
		for _, v := range vals {
			hdr.Add(k, v)
		}
	}
	return hdr
}

func toGRPCError(err error) error {
	if _, ok := status.FromError(err); ok {
		return err
	}
	if ae, ok := errors.AsType[*authz.Error](err); ok {
		switch ae.Code {
		case authz.CodeUnauthenticated:
			return status.Error(codes.Unauthenticated, ae.Err.Error())
		case authz.CodePermissionDenied:
			return status.Error(codes.PermissionDenied, ae.Err.Error())
		default:
			return status.Error(codes.Internal, ae.Err.Error())
		}
	}
	if ce, ok := errors.AsType[*connect.Error](err); ok {
		switch ce.Code() {
		case connect.CodeUnauthenticated:
			return status.Error(codes.Unauthenticated, ce.Message())
		case connect.CodePermissionDenied:
			return status.Error(codes.PermissionDenied, ce.Message())
		case connect.CodeInvalidArgument:
			return status.Error(codes.InvalidArgument, ce.Message())
		case connect.CodeNotFound:
			return status.Error(codes.NotFound, ce.Message())
		case connect.CodeDeadlineExceeded:
			return status.Error(codes.DeadlineExceeded, ce.Message())
		default:
			return status.Error(codes.Internal, ce.Message())
		}
	}
	return status.Error(codes.Internal, err.Error())
}
