package webcustom

import (
	"context"

	"connectrpc.com/connect"
	"github.com/xiangma9712/facet/examples/commerce/gen/webbff"
	commercev1 "github.com/xiangma9712/facet/gen/proto/examples/commerce/v1"
	"github.com/xiangma9712/facet/pkg/auth"
)

// Handlers implements webbff.CustomHandlers (the Facet Escape Hatch).
// Authentication, Token Exchange, routing, and JSON marshaling are still
// handled automatically by generated webbff code.
type Handlers struct{}

var _ webbff.CustomHandlers = (*Handlers)(nil)

// BulkCancelOrders demonstrates complex partial-success batch orchestration in Go
// while every Core RPC call still inherits the exchanged internal token & Core Authz.
func (h *Handlers) BulkCancelOrders(ctx context.Context, clients webbff.Clients, in webbff.BulkCancelOrdersInput) (webbff.BulkCancelOrdersOutput, error) {
	var cancelled int64
	failed := make([]string, 0)
	for _, id := range in.OrderIds {
		_, err := clients.OrderService.CancelOrder(ctx, connect.NewRequest(&commercev1.CancelOrderRequest{
			Id:     id,
			Reason: in.Reason,
		}))
		if err != nil {
			failed = append(failed, id)
			continue
		}
		cancelled++
	}
	return webbff.BulkCancelOrdersOutput{
		CancelledCount: cancelled,
		FailedIds:      failed,
	}, nil
}

// GetStatus implements an auth: public endpoint.
func (h *Handlers) GetStatus(_ context.Context, _ webbff.Clients, _ webbff.GetStatusInput) (webbff.GetStatusOutput, error) {
	return webbff.GetStatusOutput{Status: "ok"}, nil
}

// GetMe implements an auth: optional endpoint that adapts to authenticated vs anonymous callers.
func (h *Handlers) GetMe(ctx context.Context, _ webbff.Clients, _ webbff.GetMeInput) (webbff.GetMeOutput, error) {
	p, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		return webbff.GetMeOutput{Authenticated: false}, nil
	}
	return webbff.GetMeOutput{
		Authenticated: true,
		Subject:       p.Subject,
	}, nil
}
