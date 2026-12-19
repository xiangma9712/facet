package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/xiangma9712/facet/examples/commerce/core"
	"github.com/xiangma9712/facet/examples/commerce/gen/mcpbff"
	"github.com/xiangma9712/facet/examples/commerce/gen/webbff"
	"github.com/xiangma9712/facet/examples/commerce/webcustom"
	"github.com/xiangma9712/facet/gen/proto/examples/commerce/v1/commercev1connect"
	"github.com/xiangma9712/facet/gen/proto/facet/authz/v1/authzv1connect"
	"github.com/xiangma9712/facet/pkg/auth"
	_ "github.com/xiangma9712/facet/pkg/auth/pqc"
	"github.com/xiangma9712/facet/pkg/authz"
	"github.com/xiangma9712/facet/pkg/runtime"
)

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Rotating signing keys per BFF (separate processes):
	//    - Web BFF: ES384 (default), 3-hour automatic key rotation
	//    - MCP BFF: ML-DSA-65 (post-quantum opt-in), 3-hour automatic key rotation
	//    - Host Confirmation: ES384 key manager
	webKeys, err := auth.NewRotatingKeyManager() // default: ES384, 3h rotation
	must(err)
	webKeys.StartAutoRotate(ctx)

	mcpKeys, err := auth.NewRotatingKeyManager(auth.WithAlgorithm(auth.AlgMLDSA65)) // PQC opt-in
	must(err)
	mcpKeys.StartAutoRotate(ctx)

	confirmKeys, err := auth.NewRotatingKeyManager()
	must(err)

	// Expose each BFF's /.well-known/jwks.json endpoint (as separate BFF processes do).
	webJWKSSrv := httptest.NewServer(webKeys.JWKSHandler())
	defer webJWKSSrv.Close()
	mcpJWKSSrv := httptest.NewServer(mcpKeys.JWKSHandler())
	defer mcpJWKSSrv.Close()

	// 2. Boot Core gRPC Server (HTTP/2 h2c) with Remote JWKS Verifier,
	//    gRPC CapabilityService, AuditSink, and Context Witness Guard.
	store := core.NewDemoStore()
	authorizer := store.Authorizer()

	var auditMu sync.Mutex
	var auditLog []authz.AuditEvent
	auditSink := authz.AuditSinkFunc(func(_ context.Context, evt authz.AuditEvent) {
		auditMu.Lock()
		auditLog = append(auditLog, evt)
		auditMu.Unlock()
	})

	verifier := auth.NewVerifier("commerce-core", map[string]auth.TrustedIssuer{
		"web-bff": {
			KeyProvider:    auth.NewRemoteJWKSProvider(webJWKSSrv.URL, webJWKSSrv.Client()),
			AllowedSurface: auth.SurfaceWeb,
			ScopeCeiling:   webbff.ScopeCeiling(),
			AllowedAlgs:    []auth.SigningAlgorithm{auth.AlgES384},
		},
		"mcp-bff": {
			KeyProvider:    auth.NewRemoteJWKSProvider(mcpJWKSSrv.URL, mcpJWKSSrv.Client()),
			AllowedSurface: auth.SurfaceMCP,
			ScopeCeiling:   mcpbff.ScopeCeiling(),
			AllowedAlgs:    []auth.SigningAlgorithm{auth.AlgMLDSA65},
		},
	})

	coreOpts := connect.WithInterceptors(
		authz.NewCoreInterceptor(verifier, authorizer, authz.NewProtoRuleResolver(), authz.WithAuditSink(auditSink)),
	)
	svc := &core.Service{Store: store}
	coreMux := http.NewServeMux()
	coreMux.Handle(commercev1connect.NewOrderServiceHandler(svc, coreOpts))
	coreMux.Handle(commercev1connect.NewCustomerServiceHandler(svc, coreOpts))
	coreMux.Handle(commercev1connect.NewShippingServiceHandler(svc, coreOpts))
	coreMux.Handle(authzv1connect.NewCapabilityServiceHandler(authz.NewCapabilityServer(authorizer), coreOpts))

	// Serve real HTTP/2 gRPC (h2c) on Core!
	coreSrv := httptest.NewServer(runtime.NewGRPCServerHandler(coreMux))
	defer coreSrv.Close()

	// 3. Separate-process BFF -> Core native gRPC (HTTP/2 h2c) clients with automatic token + request_id propagation.
	h2cClient := runtime.NewH2CClient()
	grpcOpts := runtime.NewGRPCClientOptions()
	orderClient := commercev1connect.NewOrderServiceClient(h2cClient, coreSrv.URL, grpcOpts...)
	customerClient := commercev1connect.NewCustomerServiceClient(h2cClient, coreSrv.URL, grpcOpts...)
	shippingClient := commercev1connect.NewShippingServiceClient(h2cClient, coreSrv.URL, grpcOpts...)
	capClient := authzv1connect.NewCapabilityServiceClient(h2cClient, coreSrv.URL, grpcOpts...)

	// 4. Boot Web BFF (ES384 Token Exchange -> gRPC Core + Escape Hatch).
	webExchanger := auth.NewLocalTokenExchanger("web-bff", auth.SurfaceWeb, "commerce-core", webKeys, 60*time.Second, webbff.ScopeCeiling())
	webAdapter := auth.ChainAdapters([]auth.AuthAdapter{
		auth.AuthAdapterFunc(func(_ context.Context, r *http.Request) (*auth.EdgeIdentity, error) {
			cookie, err := r.Cookie("session")
			if err != nil {
				return nil, auth.ErrNoCredentials
			}
			if cookie.Value != "alice-session" {
				return nil, errors.New("invalid session cookie")
			}
			return &auth.EdgeIdentity{
				Subject:       "user:alice",
				TenantID:      "tenant_acme",
				GrantedScopes: []string{"orders:read", "orders:cancel", "customers:read", "shipping:read", "pii:read"},
			}, nil
		}),
		auth.AuthAdapterFunc(func(_ context.Context, r *http.Request) (*auth.EdgeIdentity, error) {
			hdr := r.Header.Get("Authorization")
			if hdr == "" {
				return nil, auth.ErrNoCredentials
			}
			if hdr != "Bearer alice-web-token" {
				return nil, errors.New("invalid bearer token")
			}
			return &auth.EdgeIdentity{
				Subject:       "user:alice",
				TenantID:      "tenant_acme",
				GrantedScopes: []string{"orders:read", "orders:cancel", "customers:read", "shipping:read", "pii:read"},
			}, nil
		}),
	})
	web := webbff.NewBFF(webbff.Clients{
		OrderService:      orderClient,
		CustomerService:   customerClient,
		ShippingService:   shippingClient,
		CapabilityService: capClient,
	}, webAdapter, webExchanger, &webcustom.Handlers{})
	webMux := http.NewServeMux()
	webMux.Handle("GET /.well-known/jwks.json", webKeys.JWKSHandler())
	web.RegisterHTTP(webMux)
	webSrv := httptest.NewServer(webMux)
	defer webSrv.Close()

	// 5. Boot MCP Server (ML-DSA-65 PQC Token Exchange -> gRPC Core + SignedConfirmationTicket).
	mcpExchanger := auth.NewLocalTokenExchanger("mcp-bff", auth.SurfaceMCP, "commerce-core", mcpKeys, 60*time.Second, mcpbff.ScopeCeiling())
	mcpAdapter := auth.AuthAdapterFunc(func(_ context.Context, r *http.Request) (*auth.EdgeIdentity, error) {
		hdr := r.Header.Get("Authorization")
		if hdr == "" {
			return nil, auth.NewMCPBearerChallenge("https://api.example.com/.well-known/oauth-protected-resource", "", "OAuth 2.1 bearer token required")
		}
		if !strings.HasPrefix(hdr, "Bearer mcp-alice-") {
			return nil, auth.NewMCPBearerChallenge("https://api.example.com/.well-known/oauth-protected-resource", "invalid_token", "invalid MCP access token")
		}
		return &auth.EdgeIdentity{
			Subject:       "user:alice",
			Actor:         &auth.Actor{ID: "agent:claude-desktop", Kind: auth.ActorKindAIAgent, ClientID: "mcp-client-1"},
			TenantID:      "tenant_acme",
			GrantedScopes: []string{"orders:read", "orders:cancel", "orders:admin_delete", "customers:read", "shipping:read", "pii:read"},
		}, nil
	})
	mcp := mcpbff.NewBFF(mcpbff.Clients{
		OrderService:    orderClient,
		CustomerService: customerClient,
		ShippingService: shippingClient,
	}, mcpAdapter, mcpExchanger)
	mcpRuntime := runtime.NewMCPServer("commerce-mcp", "0.1.0", mcpAdapter, mcpExchanger)
	mcpRuntime.ConfirmationVerifier = &auth.SignedConfirmationTicket{
		KeyProvider: confirmKeys,
		NonceStore:  auth.NewInMemoryNonceStore(),
	}
	mcp.RegisterMCP(mcpRuntime)
	mcpSrv := httptest.NewServer(mcpRuntime)
	defer mcpSrv.Close()

	fmt.Println("=== 1. Web BFF (ES384 -> gRPC Core): GET /api/orders?status=CONFIRMED&limit=1 ===")
	doHTTP(http.MethodGet, webSrv.URL+"/api/orders?status=CONFIRMED&limit=1", "Bearer alice-web-token", "", "")

	fmt.Println("\n=== 2. Web BFF (ES384 -> gRPC Core + CapabilityService gRPC): GET /api/orders/ord_1 (with incoming W3C traceparent) ===")
	doHTTP(http.MethodGet, webSrv.URL+"/api/orders/ord_1", "Bearer alice-web-token", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "")

	fmt.Println("\n=== 3. MCP Server (ML-DSA-65 PQC -> gRPC Core): list_orders (max_items=2 token cap) ===")
	doHTTP(http.MethodPost, mcpSrv.URL, "Bearer mcp-alice-1", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_orders","arguments":{"status":""}}}`)

	fmt.Println("\n=== 4. MCP Server: cancel_order WITHOUT confirmation -> Structured Recovery Hint ===")
	doHTTP(http.MethodPost, mcpSrv.URL, "Bearer mcp-alice-1", "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_1","reason":"changed mind"}}}`)

	fmt.Println("\n=== 5. MCP Server: cancel_order WITH valid ES384 SignedConfirmationTicket ===")
	ticket, err := auth.MintConfirmationTicket(confirmKeys, "user:alice", "cancel_order", json.RawMessage(`{"order_id":"ord_1","reason":"changed mind"}`), time.Minute)
	must(err)
	doHTTP(http.MethodPost, mcpSrv.URL, "Bearer mcp-alice-1", "", fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_1","reason":"changed mind"},"_meta":{"confirmation_token":%q}}}`, ticket))

	fmt.Printf("\n=== 6. Core Audit Trail (%d cross-surface gRPC decisions recorded) ===\n", len(auditLog))
	for _, evt := range auditLog {
		traceShort := evt.TraceID
		if len(traceShort) > 8 {
			traceShort = traceShort[:8]
		}
		fmt.Printf("  [%s] surface=%-4s sub=%-10s actor=%-20s allowed=%-5v proc=%s trace=%s span=%s parent=%s\n",
			evt.Timestamp.Format("15:04:05"), evt.Surface, evt.Subject, evt.ActorID, evt.Allowed, evt.Procedure, traceShort, evt.SpanID, evt.ParentSpanID)
	}
}

func doHTTP(method, url, authzHdr, traceparent, body string) {
	req, err := http.NewRequestWithContext(context.Background(), method, url, bytes.NewBufferString(body))
	must(err)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if authzHdr != "" {
		req.Header.Set("Authorization", authzHdr)
	}
	if traceparent != "" {
		req.Header.Set("traceparent", traceparent)
	}
	resp, err := http.DefaultClient.Do(req)
	must(err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	must(err)
	if wa := resp.Header.Get("WWW-Authenticate"); wa != "" {
		fmt.Printf("WWW-Authenticate: %s\n", wa)
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, raw, "", "  ") == nil {
		fmt.Printf("HTTP %d (traceparent: %s)\n%s\n", resp.StatusCode, resp.Header.Get("traceparent"), pretty.String())
	} else {
		fmt.Printf("HTTP %d\n%s\n", resp.StatusCode, string(raw))
	}
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
