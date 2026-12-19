package authz

import (
	"context"

	"connectrpc.com/connect"
	authzv1 "github.com/xiangma9712/facet/gen/proto/facet/authz/v1"
	"github.com/xiangma9712/facet/gen/proto/facet/authz/v1/authzv1connect"
)

// CapabilityServer implements facet.authz.v1.CapabilityService over gRPC inside Core,
// enabling separate-process BFFs to compute UI capability flags using Core's Authorizer
// and the verified Principal from the exchanged internal token.
type CapabilityServer struct {
	Authorizer Authorizer
}

var _ authzv1connect.CapabilityServiceHandler = (*CapabilityServer)(nil)

func NewCapabilityServer(authorizer Authorizer) *CapabilityServer {
	return &CapabilityServer{Authorizer: authorizer}
}

func (s *CapabilityServer) EvaluateCapabilities(
	ctx context.Context,
	req *connect.Request[authzv1.EvaluateCapabilitiesRequest],
) (*connect.Response[authzv1.EvaluateCapabilitiesResponse], error) {
	allowed, err := EvaluateCapabilities(ctx, s.Authorizer, req.Msg.GetResource(), req.Msg.GetActions())
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&authzv1.EvaluateCapabilitiesResponse{
		Allowed: allowed,
	}), nil
}
