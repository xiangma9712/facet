package runtime

import (
	"context"
	"net/http"

	"connectrpc.com/connect"
	"github.com/xiangma9712/facet/pkg/auth"
	"github.com/xiangma9712/facet/pkg/tracectx"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c" //nolint:staticcheck // SA1019: retained for NewGRPCServerHandler compatibility
)

// NewGRPCServerHandler wraps a Core http.ServeMux with HTTP/2 cleartext (h2c) support
// so separate-process BFFs can talk native gRPC over HTTP/2 to Core without TLS friction
// in internal clusters or local dev (while supporting standard TLS HTTP/2 in production).
// For new servers, prefer configuring http.Server.Protocols with SetUnencryptedHTTP2(true).
func NewGRPCServerHandler(h http.Handler) http.Handler {
	return h2c.NewHandler(h, &http2.Server{}) //nolint:staticcheck // SA1019: preserve http.Handler signature
}

// NewH2CClient returns an *http.Client configured for prior-knowledge HTTP/2 (h2c)
// for separate-process BFF -> Core native gRPC communication.
func NewH2CClient() *http.Client {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return &http.Client{
		Transport: &http.Transport{
			Protocols: p,
		},
	}
}

// NewGRPCClientOptions returns standard Connect client options configured for native gRPC
// framing (`application/grpc`), automatic short-lived internal token propagation, and W3C Trace Context propagation.
func NewGRPCClientOptions() []connect.ClientOption {
	return []connect.ClientOption{
		connect.WithGRPC(),
		connect.WithInterceptors(
			auth.NewOutboundTokenInterceptor(),
			newTraceContextOutboundInterceptor(),
		),
	}
}

func newTraceContextOutboundInterceptor() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			ctx, _ = tracectx.StartSpan(ctx)
			tracectx.InjectHeaders(ctx, req.Header())
			return next(ctx, req)
		}
	}
}
