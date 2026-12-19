package authzgrpc_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commercev1 "github.com/xiangma9712/facet/gen/proto/examples/commerce/v1"
	authzv1 "github.com/xiangma9712/facet/gen/proto/facet/authz/v1"
	"github.com/xiangma9712/facet/pkg/auth"
	"github.com/xiangma9712/facet/pkg/authz"
	authzgrpc "github.com/xiangma9712/facet/pkg/authz/grpc"
	"github.com/xiangma9712/facet/pkg/tracectx"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	orderSvcName          = "examples.commerce.v1.OrderService"
	getOrderProcedure     = "/" + orderSvcName + "/GetOrder"
	cancelOrderProcedure  = "/" + orderSvcName + "/CancelOrder"
	deleteOrderProcedure  = "/" + orderSvcName + "/DeleteOrderPermanently"
	incomingTraceIDSample = "4bf92f3577b34da6a3ce929d0e0e4736"
	incomingSpanIDSample  = "00f067aa0ba902b7"
)

type orderServer struct {
	skipAuthz atomic.Bool
	denyAll   atomic.Bool
}

func (s *orderServer) getOrder(ctx context.Context, req *commercev1.GetOrderRequest) (*commercev1.GetOrderResponse, error) {
	if !s.skipAuthz.Load() {
		if err := authz.Require(ctx, "order:"+req.GetId(), "orders:read"); err != nil {
			return nil, err
		}
	}
	return &commercev1.GetOrderResponse{
		Order: &commercev1.Order{Id: req.GetId(), Status: "CONFIRMED"},
	}, nil
}

func (s *orderServer) cancelOrder(ctx context.Context, req *commercev1.CancelOrderRequest) (*commercev1.CancelOrderResponse, error) {
	if err := authz.Require(ctx, "order:"+req.GetId(), "orders:cancel"); err != nil {
		return nil, err
	}
	return &commercev1.CancelOrderResponse{
		Order: &commercev1.Order{Id: req.GetId(), Status: "CANCELLED"},
	}, nil
}

func (s *orderServer) deleteOrder(_ context.Context, _ *commercev1.DeleteOrderPermanentlyRequest) *commercev1.DeleteOrderPermanentlyResponse {
	return &commercev1.DeleteOrderPermanentlyResponse{Deleted: true}
}

func registerOrderService(srv *grpc.Server, impl *orderServer) {
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: orderSvcName,
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "GetOrder",
				Handler: func(svc any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					in := new(commercev1.GetOrderRequest)
					if err := dec(in); err != nil {
						return nil, err
					}
					if interceptor == nil {
						return svc.(*orderServer).getOrder(ctx, in)
					}
					info := &grpc.UnaryServerInfo{Server: svc, FullMethod: getOrderProcedure}
					return interceptor(ctx, in, info, func(nextCtx context.Context, req any) (any, error) {
						return svc.(*orderServer).getOrder(nextCtx, req.(*commercev1.GetOrderRequest))
					})
				},
			},
			{
				MethodName: "CancelOrder",
				Handler: func(svc any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					in := new(commercev1.CancelOrderRequest)
					if err := dec(in); err != nil {
						return nil, err
					}
					if interceptor == nil {
						return svc.(*orderServer).cancelOrder(ctx, in)
					}
					info := &grpc.UnaryServerInfo{Server: svc, FullMethod: cancelOrderProcedure}
					return interceptor(ctx, in, info, func(nextCtx context.Context, req any) (any, error) {
						return svc.(*orderServer).cancelOrder(nextCtx, req.(*commercev1.CancelOrderRequest))
					})
				},
			},
			{
				MethodName: "DeleteOrderPermanently",
				Handler: func(svc any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					in := new(commercev1.DeleteOrderPermanentlyRequest)
					if err := dec(in); err != nil {
						return nil, err
					}
					if interceptor == nil {
						return svc.(*orderServer).deleteOrder(ctx, in), nil
					}
					info := &grpc.UnaryServerInfo{Server: svc, FullMethod: deleteOrderProcedure}
					return interceptor(ctx, in, info, func(nextCtx context.Context, req any) (any, error) {
						return svc.(*orderServer).deleteOrder(nextCtx, req.(*commercev1.DeleteOrderPermanentlyRequest)), nil
					})
				},
			},
		},
	}, impl)
}

func startTestGRPCServer(t *testing.T, impl *orderServer, ic grpc.UnaryServerInterceptor) *grpc.ClientConn {
	t.Helper()
	var lc net.ListenConfig
	lis, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer(grpc.UnaryInterceptor(ic))
	registerOrderService(srv, impl)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient(
		lis.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(authzgrpc.NewUnaryClientInterceptor()),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestGRPCInterceptor_Level2PrincipalExtractor(t *testing.T) {
	var mu sync.Mutex
	var events []authz.AuditEvent
	auditSink := authz.AuditSinkFunc(func(_ context.Context, evt authz.AuditEvent) {
		mu.Lock()
		events = append(events, evt)
		mu.Unlock()
	})
	impl := &orderServer{}

	extractor := func(_ context.Context, h http.Header) (*auth.Principal, error) {
		sub := h.Get("x-spiffe-subject")
		if sub == "" {
			return nil, errors.New("missing x-spiffe-subject")
		}
		p := &auth.Principal{
			Subject: sub,
			Surface: auth.Surface(h.Get("x-surface")),
			Scopes:  strings.Split(h.Get("x-scopes"), ","),
		}
		if actor := h.Get("x-actor-id"); actor != "" {
			p.Actor = &auth.Actor{ID: actor, Kind: auth.ActorKindAIAgent}
		}
		return p, nil
	}
	authorizer := authz.AuthorizerFunc(func(_ context.Context, _ *auth.Principal, _, _ string) (bool, error) {
		return !impl.denyAll.Load(), nil
	})
	resolver := authz.MapRuleResolver{
		getOrderProcedure: {
			Scope:         "orders:read",
			ResourceCheck: authzv1.ResourceCheck_RESOURCE_CHECK_REQUIRED,
			AiAgentPolicy: authzv1.AIAgentPolicy_AI_AGENT_POLICY_ALLOW,
		},
		cancelOrderProcedure: {
			Scope:         "orders:cancel",
			ResourceCheck: authzv1.ResourceCheck_RESOURCE_CHECK_REQUIRED,
			AiAgentPolicy: authzv1.AIAgentPolicy_AI_AGENT_POLICY_REQUIRE_CONFIRMATION,
		},
	}

	conn := startTestGRPCServer(t, impl, authzgrpc.NewUnaryServerInterceptorWithExtractor(extractor, authorizer, resolver, authz.WithAuditSink(auditSink)))

	// 1. Missing identity -> Unauthenticated.
	var out commercev1.GetOrderResponse
	err := conn.Invoke(t.Context(), getOrderProcedure, &commercev1.GetOrderRequest{Id: "ord_1"}, &out)
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated, got %v", err)
	}

	// 2. Default-Deny for undeclared method -> PermissionDenied.
	mdCtx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs(
		"x-spiffe-subject", "spiffe://cluster/user/alice",
		"x-scopes", "orders:admin_delete",
	))
	var delOut commercev1.DeleteOrderPermanentlyResponse
	err = conn.Invoke(mdCtx, deleteOrderProcedure, &commercev1.DeleteOrderPermanentlyRequest{Id: "ord_1"}, &delOut)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for default-deny RPC, got %v", err)
	}

	// 3. Valid custom principal + incoming W3C traceparent -> OK.
	okCtx := tracectx.WithSpanContext(t.Context(), tracectx.SpanContext{
		TraceID:    incomingTraceIDSample,
		SpanID:     incomingSpanIDSample,
		TraceFlags: tracectx.FlagSampled,
	})
	okCtx = metadata.NewOutgoingContext(okCtx, metadata.Pairs(
		"x-spiffe-subject", "spiffe://cluster/user/alice",
		"x-surface", "web",
		"x-scopes", "orders:read",
	))
	if err := conn.Invoke(okCtx, getOrderProcedure, &commercev1.GetOrderRequest{Id: "ord_1"}, &out); err != nil {
		t.Fatalf("expected GetOrder OK, got %v", err)
	}
	if out.GetOrder().GetId() != "ord_1" {
		t.Fatalf("unexpected order response: %+v", out.GetOrder())
	}

	// 4. AI agent calling REQUIRE_CONFIRMATION without confirmation -> PermissionDenied.
	aiCtx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs(
		"x-spiffe-subject", "spiffe://cluster/user/alice",
		"x-surface", "mcp",
		"x-scopes", "orders:cancel",
		"x-actor-id", "agent:claude",
	))
	var cancelOut commercev1.CancelOrderResponse
	err = conn.Invoke(aiCtx, cancelOrderProcedure, &commercev1.CancelOrderRequest{Id: "ord_1", Reason: "test"}, &cancelOut)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for unconfirmed AI call, got %v", err)
	}

	// 5. Resource authorizer denial via authz.Require (*connect.Error mapped cleanly to codes.PermissionDenied).
	impl.denyAll.Store(true)
	err = conn.Invoke(okCtx, getOrderProcedure, &commercev1.GetOrderRequest{Id: "ord_2"}, &out)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied from authz.Require, got %v", err)
	}
	impl.denyAll.Store(false)

	// 6. Witness Guard blocks handler that skips authz.Require -> codes.Internal.
	impl.skipAuthz.Store(true)
	err = conn.Invoke(okCtx, getOrderProcedure, &commercev1.GetOrderRequest{Id: "ord_1"}, &out)
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected Internal on witness violation, got %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 6 {
		t.Fatalf("expected 6 audit events, got %d", len(events))
	}
	if events[2].TraceID != incomingTraceIDSample || events[2].SpanID == "" {
		t.Fatalf("expected propagated W3C trace context on audit event, got %+v", events[2])
	}
}

func TestGRPCInterceptor_Level3TokenAndTracePropagation(t *testing.T) {
	keys, err := auth.NewRotatingKeyManager(auth.WithAlgorithm(auth.AlgES384), auth.WithRotationInterval(3*time.Hour))
	if err != nil {
		t.Fatalf("NewRotatingKeyManager: %v", err)
	}
	exchanger := auth.NewLocalTokenExchanger("web-bff", auth.SurfaceWeb, "commerce-core", keys, time.Minute, []string{"orders:read"})
	verifier := auth.NewVerifier("commerce-core", map[string]auth.TrustedIssuer{
		"web-bff": {
			AllowedSurface: auth.SurfaceWeb,
			ScopeCeiling:   []string{"orders:read"},
			AllowedAlgs:    []auth.SigningAlgorithm{auth.AlgES384},
			KeyProvider:    keys,
		},
	})

	var mu sync.Mutex
	var events []authz.AuditEvent
	auditSink := authz.AuditSinkFunc(func(_ context.Context, evt authz.AuditEvent) {
		mu.Lock()
		events = append(events, evt)
		mu.Unlock()
	})
	allowAll := authz.AuthorizerFunc(func(_ context.Context, _ *auth.Principal, _, _ string) (bool, error) {
		return true, nil
	})
	resolver := authz.MapRuleResolver{
		getOrderProcedure: {
			Scope:         "orders:read",
			ResourceCheck: authzv1.ResourceCheck_RESOURCE_CHECK_REQUIRED,
			AiAgentPolicy: authzv1.AIAgentPolicy_AI_AGENT_POLICY_ALLOW,
		},
	}

	conn := startTestGRPCServer(t, &orderServer{}, authzgrpc.NewUnaryServerInterceptor(verifier, allowAll, resolver, authz.WithAuditSink(auditSink)))

	tok, _, err := exchanger.Exchange(&auth.EdgeIdentity{
		Subject:       "user:alice",
		TenantID:      "tenant_1",
		GrantedScopes: []string{"orders:read"},
	}, auth.ExchangeOptions{})
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}

	ctx := auth.ContextWithRawToken(t.Context(), tok)
	ctx = tracectx.WithSpanContext(ctx, tracectx.SpanContext{
		TraceID:    incomingTraceIDSample,
		SpanID:     incomingSpanIDSample,
		TraceFlags: tracectx.FlagSampled,
	})

	var out commercev1.GetOrderResponse
	if err := conn.Invoke(ctx, getOrderProcedure, &commercev1.GetOrderRequest{Id: "ord_9"}, &out); err != nil {
		t.Fatalf("expected Level 3 gRPC call OK, got %v", err)
	}
	if out.GetOrder().GetId() != "ord_9" {
		t.Fatalf("unexpected response: %+v", out.GetOrder())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 || events[0].Subject != "user:alice" || events[0].Surface != auth.SurfaceWeb || events[0].TraceID != incomingTraceIDSample {
		t.Fatalf("unexpected Level 3 audit event: %+v", events)
	}
}
