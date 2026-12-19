// Command quickstart demonstrates Facet Level 1 (zero-lock-in `-client minimal`):
// zero imports from facet/pkg/* or connectrpc.com/connect — just stdlib net/http,
// generated pure Go client interfaces, RequestAuthenticator, HasScope, and ErrorWriter.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"

	"github.com/xiangma9712/facet/examples/quickstart/gen/webbff"
	commercev1 "github.com/xiangma9712/facet/gen/proto/examples/commerce/v1"
	authzv1 "github.com/xiangma9712/facet/gen/proto/facet/authz/v1"
)

var (
	errUnauthenticated = errors.New("unauthenticated")
	errForbidden       = errors.New("forbidden")
	errNotFound        = errors.New("not found")
)

type viewerKey struct{}

type viewer struct {
	id     string
	scopes []string
}

func newServer() http.Handler {
	store := newInMemoryClients()
	bff := webbff.NewBFF(webbff.Clients{
		OrderService:      store,
		CustomerService:   store,
		ShippingService:   store,
		CapabilityService: store,
	}, customStub{})

	// 1. Plug in your existing edge auth (Envoy/OIDC/Cookie/API Key).
	bff.Authenticator = func(ctx context.Context, r *http.Request, optional bool) (context.Context, error) {
		user := r.Header.Get("X-User")
		if user == "" {
			if optional {
				return ctx, nil
			}
			return nil, errUnauthenticated
		}
		var scopes []string
		if raw := r.Header.Get("X-Scopes"); raw != "" {
			scopes = strings.Split(raw, ",")
		}
		return context.WithValue(ctx, viewerKey{}, viewer{id: user, scopes: scopes}), nil
	}

	// 2. Drive conditional field guards (`when: auth.has_scope('pii:read')`).
	bff.HasScope = func(ctx context.Context, scope string) bool {
		v, ok := ctx.Value(viewerKey{}).(viewer)
		return ok && slices.Contains(v.scopes, scope)
	}

	// 3. Map domain/validation errors to exact HTTP status codes (no more catch-all 500s).
	bff.ErrorWriter = func(w http.ResponseWriter, _ *http.Request, err error) {
		status := http.StatusInternalServerError
		code := "internal"
		msg := "internal server error"
		var fields map[string]string
		switch ve, ok := errors.AsType[*webbff.ValidationError](err); {
		case ok:
			status, code, msg, fields = http.StatusBadRequest, "invalid_argument", ve.Error(), ve.Fields
		case errors.Is(err, errNotFound):
			status, code, msg = http.StatusNotFound, "not_found", err.Error()
		case errors.Is(err, errForbidden):
			status, code, msg = http.StatusForbidden, "permission_denied", err.Error()
		}
		payload := map[string]any{"code": code, "message": msg}
		if len(fields) > 0 {
			payload["fields"] = fields
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": payload})
	}

	mux := http.NewServeMux()
	bff.RegisterHTTP(mux)
	return mux
}

func main() {
	srv := httptest.NewServer(newServer())
	defer srv.Close()

	calls := []struct {
		label  string
		path   string
		user   string
		scopes string
	}{
		{"1. GET /api/orders/ord_1 (no pii:read -> email redacted)", "/api/orders/ord_1", "user:alice", "orders:read,customers:read,shipping:read"},
		{"2. GET /api/orders/ord_1 (with pii:read -> email shown)", "/api/orders/ord_1", "user:alice", "orders:read,customers:read,shipping:read,pii:read"},
		{"3. GET /api/orders/ord_missing (custom ErrorWriter -> 404)", "/api/orders/ord_missing", "user:alice", "orders:read"},
		{"4. GET /api/orders?limit=999 (Input.Validate -> 400)", "/api/orders?limit=999", "user:alice", "orders:read"},
	}

	for _, c := range calls {
		fmt.Printf("=== %s ===\n", c.label)
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+c.path, nil)
		if err != nil {
			panic(err)
		}
		req.Header.Set("X-User", c.user)
		req.Header.Set("X-Scopes", c.scopes)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			panic(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var pretty bytes.Buffer
		if json.Indent(&pretty, body, "", "  ") == nil {
			fmt.Printf("HTTP %d\n%s\n\n", resp.StatusCode, pretty.String())
		} else {
			fmt.Printf("HTTP %d\n%s\n\n", resp.StatusCode, string(body))
		}
	}
}

// inMemoryClients implements the generated pure Go client interfaces directly.
// In production, replace with thin adapters over google.golang.org/grpc or Connect clients.
type inMemoryClients struct {
	orders    map[string]*commercev1.Order
	customers map[string]*commercev1.Customer
	shipping  map[string]*commercev1.ShippingStatus
}

func newInMemoryClients() *inMemoryClients {
	return &inMemoryClients{
		orders: map[string]*commercev1.Order{
			"ord_1": {
				Id: "ord_1", CustomerId: "user:alice", Status: "CONFIRMED",
				TotalAmount:       &commercev1.Money{Cents: 12900, Currency: "USD"},
				InternalMarginBps: 2450,
				CreatedAt:         "2026-12-18T10:00:00Z",
			},
			"ord_2": {
				Id: "ord_2", CustomerId: "user:bob", Status: "CONFIRMED",
				TotalAmount:       &commercev1.Money{Cents: 5400, Currency: "USD"},
				InternalMarginBps: 1900,
				CreatedAt:         "2026-12-18T11:00:00Z",
			},
		},
		customers: map[string]*commercev1.Customer{
			"user:alice": {Id: "user:alice", DisplayName: "Alice Tanaka", Email: "alice@example.com", SsnLast4: "1234"},
			"user:bob":   {Id: "user:bob", DisplayName: "Bob Sato", Email: "bob@example.com", SsnLast4: "5678"},
		},
		shipping: map[string]*commercev1.ShippingStatus{
			"ord_1": {OrderId: "ord_1", State: "IN_TRANSIT", Carrier: "Yamato"},
		},
	}
}

func (c *inMemoryClients) GetOrder(ctx context.Context, req *commercev1.GetOrderRequest) (*commercev1.GetOrderResponse, error) {
	v, _ := ctx.Value(viewerKey{}).(viewer)
	ord, ok := c.orders[req.GetId()]
	if !ok {
		return nil, errNotFound
	}
	if ord.GetCustomerId() != v.id {
		return nil, errForbidden
	}
	return &commercev1.GetOrderResponse{Order: ord}, nil
}

func (c *inMemoryClients) ListOrders(ctx context.Context, req *commercev1.ListOrdersRequest) (*commercev1.ListOrdersResponse, error) {
	v, _ := ctx.Value(viewerKey{}).(viewer)
	var out []*commercev1.Order
	for _, ord := range c.orders {
		if ord.GetCustomerId() != v.id {
			continue
		}
		if req.GetStatus() != "" && ord.GetStatus() != req.GetStatus() {
			continue
		}
		out = append(out, ord)
	}
	return &commercev1.ListOrdersResponse{Orders: out}, nil
}

func (c *inMemoryClients) CancelOrder(ctx context.Context, req *commercev1.CancelOrderRequest) (*commercev1.CancelOrderResponse, error) {
	v, _ := ctx.Value(viewerKey{}).(viewer)
	ord, ok := c.orders[req.GetId()]
	if !ok {
		return nil, errNotFound
	}
	if ord.GetCustomerId() != v.id {
		return nil, errForbidden
	}
	ord.Status = "CANCELLED"
	return &commercev1.CancelOrderResponse{Order: ord}, nil
}

func (c *inMemoryClients) GetCustomer(_ context.Context, req *commercev1.GetCustomerRequest) (*commercev1.GetCustomerResponse, error) {
	cust, ok := c.customers[req.GetId()]
	if !ok {
		return nil, errNotFound
	}
	return &commercev1.GetCustomerResponse{Customer: cust}, nil
}

func (c *inMemoryClients) GetShippingStatus(_ context.Context, req *commercev1.GetShippingStatusRequest) (*commercev1.GetShippingStatusResponse, error) {
	sh, ok := c.shipping[req.GetOrderId()]
	if !ok {
		return nil, errNotFound
	}
	return &commercev1.GetShippingStatusResponse{Shipping: sh}, nil
}

func (c *inMemoryClients) EvaluateCapabilities(_ context.Context, req *authzv1.EvaluateCapabilitiesRequest) (*authzv1.EvaluateCapabilitiesResponse, error) {
	allowed := make(map[string]bool, len(req.GetActions()))
	for _, a := range req.GetActions() {
		allowed[a] = a == "orders:cancel"
	}
	return &authzv1.EvaluateCapabilitiesResponse{Allowed: allowed}, nil
}

type customStub struct{}

func (customStub) BulkCancelOrders(_ context.Context, _ webbff.Clients, _ webbff.BulkCancelOrdersInput) (webbff.BulkCancelOrdersOutput, error) {
	return webbff.BulkCancelOrdersOutput{}, nil
}

func (customStub) GetStatus(_ context.Context, _ webbff.Clients, _ webbff.GetStatusInput) (webbff.GetStatusOutput, error) {
	return webbff.GetStatusOutput{Status: "ok"}, nil
}

func (customStub) GetMe(ctx context.Context, _ webbff.Clients, _ webbff.GetMeInput) (webbff.GetMeOutput, error) {
	v, ok := ctx.Value(viewerKey{}).(viewer)
	return webbff.GetMeOutput{Authenticated: ok, Subject: v.id}, nil
}
