package core

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"connectrpc.com/connect"
	commercev1 "github.com/xiangma9712/facet/gen/proto/examples/commerce/v1"
	"github.com/xiangma9712/facet/pkg/auth"
	"github.com/xiangma9712/facet/pkg/authz"
)

// Store holds in-memory sample commerce entities for the Facet PoC.
type Store struct {
	mu        sync.RWMutex
	orders    map[string]*commercev1.Order
	customers map[string]*commercev1.Customer
	shipping  map[string]*commercev1.ShippingStatus
	// resource owners: "order:ord_1" -> "user:alice"
	owners map[string]string
}

func NewDemoStore() *Store {
	return &Store{
		orders: map[string]*commercev1.Order{
			"ord_1": {
				Id:                "ord_1",
				TenantId:          "tenant_acme",
				CustomerId:        "cust_1",
				Status:            "CONFIRMED",
				TotalAmount:       &commercev1.Money{Cents: 12900, Currency: "USD"},
				InternalMarginBps: 2450, // Internal-only! Must never leak to Web/MCP.
				CreatedAt:         "2026-12-18T10:00:00Z",
			},
			"ord_2": {
				Id:                "ord_2",
				TenantId:          "tenant_acme",
				CustomerId:        "cust_2",
				Status:            "CONFIRMED",
				TotalAmount:       &commercev1.Money{Cents: 5400, Currency: "USD"},
				InternalMarginBps: 1900,
				CreatedAt:         "2026-12-18T11:30:00Z",
			},
			"ord_3": {
				Id:                "ord_3",
				TenantId:          "tenant_acme",
				CustomerId:        "cust_1",
				Status:            "CONFIRMED",
				TotalAmount:       &commercev1.Money{Cents: 8800, Currency: "USD"},
				InternalMarginBps: 2100,
				CreatedAt:         "2026-12-18T12:00:00Z",
			},
			"ord_4": {
				Id:                "ord_4",
				TenantId:          "tenant_acme",
				CustomerId:        "cust_1",
				Status:            "SHIPPED",
				TotalAmount:       &commercev1.Money{Cents: 4200, Currency: "USD"},
				InternalMarginBps: 1750,
				CreatedAt:         "2026-12-18T13:00:00Z",
			},
		},
		customers: map[string]*commercev1.Customer{
			"cust_1": {
				Id:                "cust_1",
				TenantId:          "tenant_acme",
				DisplayName:       "Alice Tanaka",
				Email:             "alice@example.com",
				InternalRiskScore: 12,
				SsnLast4:          "4321",
			},
			"cust_2": {
				Id:                "cust_2",
				TenantId:          "tenant_acme",
				DisplayName:       "Bob Sato",
				Email:             "bob@example.com",
				InternalRiskScore: 77,
				SsnLast4:          "9876",
			},
		},
		shipping: map[string]*commercev1.ShippingStatus{
			"ord_1": {
				OrderId: "ord_1",
				State:   "IN_TRANSIT",
				Carrier: "Yamato",
				Eta:     "2026-12-20",
			},
		},
		owners: map[string]string{
			"order:ord_1":     "user:alice",
			"order:ord_3":     "user:alice",
			"order:ord_4":     "user:alice",
			"customer:cust_1": "user:alice",
			"shipping:ord_1":  "user:alice",
			"order:ord_2":     "user:bob",
			"customer:cust_2": "user:bob",
			"shipping:ord_2":  "user:bob",
		},
	}
}

// Authorizer enforces resource ownership & action rules inside Core.
func (s *Store) Authorizer() authz.Authorizer {
	return authz.AuthorizerFunc(func(_ context.Context, p *auth.Principal, resource string, action string) (bool, error) {
		if resource == "tenant:"+p.TenantID && action == "orders:read" {
			return true, nil
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		owner, ok := s.owners[resource]
		if !ok {
			return false, nil
		}
		if p.Subject != owner {
			return false, nil
		}
		// Only admins (not regular owners) may permanently delete orders.
		if action == "orders:admin_delete" {
			return false, nil
		}
		return true, nil
	})
}

// Service implements OrderService, CustomerService, and ShippingService.
type Service struct {
	Store *Store
	// SkipAuthzCheckForTest intentionally omits authz.Require on GetOrder when true,
	// demonstrating that the Core Context Witness Guard catches missing authz checks.
	SkipAuthzCheckForTest bool
}

func (s *Service) GetOrder(ctx context.Context, req *connect.Request[commercev1.GetOrderRequest]) (*connect.Response[commercev1.GetOrderResponse], error) {
	id := req.Msg.GetId()
	if !s.SkipAuthzCheckForTest {
		if err := authz.Require(ctx, "order:"+id, "orders:read"); err != nil {
			return nil, err
		}
	}
	s.Store.mu.RLock()
	ord, ok := s.Store.orders[id]
	s.Store.mu.RUnlock()
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("order %q not found", id))
	}
	return connect.NewResponse(&commercev1.GetOrderResponse{Order: ord}), nil
}

func (s *Service) ListOrders(ctx context.Context, req *connect.Request[commercev1.ListOrdersRequest]) (*connect.Response[commercev1.ListOrdersResponse], error) {
	p, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("missing principal"))
	}
	if err := authz.Require(ctx, "tenant:"+p.TenantID, "orders:read"); err != nil {
		return nil, err
	}

	s.Store.mu.RLock()
	ids := make([]string, 0, len(s.Store.orders))
	for id := range s.Store.orders {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	statusFilter := req.Msg.GetStatus()
	cursor := req.Msg.GetCursor()
	limit := int(req.Msg.GetLimit())
	if limit <= 0 {
		limit = 50
	}

	var matched []*commercev1.Order
	for _, id := range ids {
		if cursor != "" && id <= cursor {
			continue
		}
		if s.Store.owners["order:"+id] != p.Subject {
			continue
		}
		ord := s.Store.orders[id]
		if statusFilter != "" && ord.Status != statusFilter {
			continue
		}
		matched = append(matched, ord)
	}
	s.Store.mu.RUnlock()

	var nextCursor string
	if len(matched) > limit {
		nextCursor = matched[limit-1].Id
		matched = matched[:limit]
	}
	return connect.NewResponse(&commercev1.ListOrdersResponse{
		Orders:     matched,
		NextCursor: nextCursor,
	}), nil
}

func (s *Service) CancelOrder(ctx context.Context, req *connect.Request[commercev1.CancelOrderRequest]) (*connect.Response[commercev1.CancelOrderResponse], error) {
	id := req.Msg.GetId()
	if err := authz.Require(ctx, "order:"+id, "orders:cancel"); err != nil {
		return nil, err
	}
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	ord, ok := s.Store.orders[id]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("order %q not found", id))
	}
	updated := &commercev1.Order{
		Id:                ord.Id,
		TenantId:          ord.TenantId,
		CustomerId:        ord.CustomerId,
		Status:            "CANCELLED",
		TotalAmount:       ord.TotalAmount,
		InternalMarginBps: ord.InternalMarginBps,
		CreatedAt:         ord.CreatedAt,
	}
	s.Store.orders[id] = updated
	return connect.NewResponse(&commercev1.CancelOrderResponse{Order: updated}), nil
}

func (s *Service) DeleteOrderPermanently(ctx context.Context, req *connect.Request[commercev1.DeleteOrderPermanentlyRequest]) (*connect.Response[commercev1.DeleteOrderPermanentlyResponse], error) {
	id := req.Msg.GetId()
	if err := authz.Require(ctx, "order:"+id, "orders:admin_delete"); err != nil {
		return nil, err
	}
	s.Store.mu.Lock()
	delete(s.Store.orders, id)
	s.Store.mu.Unlock()
	return connect.NewResponse(&commercev1.DeleteOrderPermanentlyResponse{Deleted: true}), nil
}

func (s *Service) GetCustomer(ctx context.Context, req *connect.Request[commercev1.GetCustomerRequest]) (*connect.Response[commercev1.GetCustomerResponse], error) {
	id := req.Msg.GetId()
	if err := authz.Require(ctx, "customer:"+id, "customers:read"); err != nil {
		return nil, err
	}
	s.Store.mu.RLock()
	cust, ok := s.Store.customers[id]
	s.Store.mu.RUnlock()
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("customer %q not found", id))
	}
	return connect.NewResponse(&commercev1.GetCustomerResponse{Customer: cust}), nil
}

func (s *Service) GetShippingStatus(ctx context.Context, req *connect.Request[commercev1.GetShippingStatusRequest]) (*connect.Response[commercev1.GetShippingStatusResponse], error) {
	id := req.Msg.GetOrderId()
	if err := authz.Require(ctx, "shipping:"+id, "shipping:read"); err != nil {
		return nil, err
	}
	s.Store.mu.RLock()
	ship, ok := s.Store.shipping[id]
	s.Store.mu.RUnlock()
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("shipping for %q not found", id))
	}
	return connect.NewResponse(&commercev1.GetShippingStatusResponse{Shipping: ship}), nil
}
