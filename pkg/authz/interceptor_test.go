package authz_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	commercev1 "github.com/xiangma9712/facet/gen/proto/examples/commerce/v1"
	"github.com/xiangma9712/facet/gen/proto/examples/commerce/v1/commercev1connect"
	authzv1 "github.com/xiangma9712/facet/gen/proto/facet/authz/v1"
	"github.com/xiangma9712/facet/pkg/auth"
	"github.com/xiangma9712/facet/pkg/authz"
)

type stubOrderService struct {
	skipAuthz bool
}

func (s *stubOrderService) GetOrder(ctx context.Context, req *connect.Request[commercev1.GetOrderRequest]) (*connect.Response[commercev1.GetOrderResponse], error) {
	if !s.skipAuthz {
		if err := authz.Require(ctx, "order:"+req.Msg.GetId(), "orders:read"); err != nil {
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}
	}
	return connect.NewResponse(&commercev1.GetOrderResponse{
		Order: &commercev1.Order{Id: req.Msg.GetId(), Status: "CONFIRMED"},
	}), nil
}

func (s *stubOrderService) ListOrders(context.Context, *connect.Request[commercev1.ListOrdersRequest]) (*connect.Response[commercev1.ListOrdersResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("unused"))
}

func (s *stubOrderService) CancelOrder(ctx context.Context, req *connect.Request[commercev1.CancelOrderRequest]) (*connect.Response[commercev1.CancelOrderResponse], error) {
	if err := authz.Require(ctx, "order:"+req.Msg.GetId(), "orders:cancel"); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	return connect.NewResponse(&commercev1.CancelOrderResponse{
		Order: &commercev1.Order{Id: req.Msg.GetId(), Status: "CANCELLED"},
	}), nil
}

func (s *stubOrderService) DeleteOrderPermanently(context.Context, *connect.Request[commercev1.DeleteOrderPermanentlyRequest]) (*connect.Response[commercev1.DeleteOrderPermanentlyResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("unused"))
}

func TestCoreInterceptor_WithPrincipalExtractorNoVerifier(t *testing.T) {
	var auditMu sync.Mutex
	var events []authz.AuditEvent
	auditSink := authz.AuditSinkFunc(func(_ context.Context, evt authz.AuditEvent) {
		auditMu.Lock()
		events = append(events, evt)
		auditMu.Unlock()
	})
	svc := &stubOrderService{}

	// Simulate an existing SPIFFE/Envoy gateway header authenticator (no Facet Verifier/keys).
	extractor := func(_ context.Context, h http.Header) (*auth.Principal, error) {
		sub := h.Get("X-SPIFFE-Subject")
		if sub == "" {
			return nil, errors.New("missing X-SPIFFE-Subject")
		}
		p := &auth.Principal{
			Subject: sub,
			Surface: auth.Surface(h.Get("X-Surface")),
			Scopes:  strings.Split(h.Get("X-Scopes"), ","),
		}
		if actor := h.Get("X-Actor-ID"); actor != "" {
			p.Actor = &auth.Actor{ID: actor, Kind: auth.ActorKindAIAgent}
		}
		if h.Get("X-User-Confirmed") == "true" {
			p.Assurances = []auth.AssuranceLevel{auth.AssuranceUserConfirmed}
		}
		return p, nil
	}

	allowAll := authz.AuthorizerFunc(func(_ context.Context, _ *auth.Principal, _, _ string) (bool, error) {
		return true, nil
	})
	resolver := authz.MapRuleResolver{
		commercev1connect.OrderServiceGetOrderProcedure: {
			Scope:         "orders:read",
			ResourceCheck: authzv1.ResourceCheck_RESOURCE_CHECK_REQUIRED,
			AiAgentPolicy: authzv1.AIAgentPolicy_AI_AGENT_POLICY_ALLOW,
		},
		commercev1connect.OrderServiceCancelOrderProcedure: {
			Scope:         "orders:cancel",
			ResourceCheck: authzv1.ResourceCheck_RESOURCE_CHECK_REQUIRED,
			AiAgentPolicy: authzv1.AIAgentPolicy_AI_AGENT_POLICY_REQUIRE_CONFIRMATION,
		},
	}

	ic := authz.NewCoreInterceptorWithExtractor(extractor, allowAll, resolver, authz.WithAuditSink(auditSink))
	mux := http.NewServeMux()
	path, handler := commercev1connect.NewOrderServiceHandler(svc, connect.WithInterceptors(ic))
	mux.Handle(path, handler)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := commercev1connect.NewOrderServiceClient(srv.Client(), srv.URL)

	// 1. Missing identity -> Unauthenticated.
	if _, err := client.GetOrder(t.Context(), connect.NewRequest(&commercev1.GetOrderRequest{Id: "ord_1"})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated, got: %v", err)
	}

	// 2. Default-Deny for undeclared RPC.
	delReq := connect.NewRequest(&commercev1.DeleteOrderPermanentlyRequest{Id: "ord_1"})
	delReq.Header().Set("X-SPIFFE-Subject", "spiffe://cluster/user/alice")
	delReq.Header().Set("X-Scopes", "orders:admin_delete")
	if _, err := client.DeleteOrderPermanently(t.Context(), delReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied for default-deny RPC, got: %v", err)
	}

	// 3. Valid custom principal passes scope + witness check.
	okReq := connect.NewRequest(&commercev1.GetOrderRequest{Id: "ord_1"})
	okReq.Header().Set("X-SPIFFE-Subject", "spiffe://cluster/user/alice")
	okReq.Header().Set("X-Surface", "web")
	okReq.Header().Set("X-Scopes", "orders:read")
	resp, err := client.GetOrder(t.Context(), okReq)
	if err != nil || resp.Msg.GetOrder().GetId() != "ord_1" {
		t.Fatalf("expected GetOrder success, got resp=%v err=%v", resp, err)
	}

	// 4. AI agent policy enforced without confirmation.
	aiReq := connect.NewRequest(&commercev1.CancelOrderRequest{Id: "ord_1", Reason: "test"})
	aiReq.Header().Set("X-SPIFFE-Subject", "spiffe://cluster/user/alice")
	aiReq.Header().Set("X-Surface", "mcp")
	aiReq.Header().Set("X-Scopes", "orders:cancel")
	aiReq.Header().Set("X-Actor-ID", "agent:claude")
	if _, err := client.CancelOrder(t.Context(), aiReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected AI confirmation denial, got: %v", err)
	}

	// 5. Context Witness Guard still blocks handlers that skip authz.Require.
	svc.skipAuthz = true
	wReq := connect.NewRequest(&commercev1.GetOrderRequest{Id: "ord_1"})
	wReq.Header().Set("X-SPIFFE-Subject", "spiffe://cluster/user/alice")
	wReq.Header().Set("X-Scopes", "orders:read")
	if _, err := client.GetOrder(t.Context(), wReq); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected CodeInternal on witness violation, got: %v", err)
	}

	auditMu.Lock()
	gotEvents := len(events)
	auditMu.Unlock()
	if gotEvents != 5 {
		t.Fatalf("expected 5 audit events, got %d", gotEvents)
	}
}
