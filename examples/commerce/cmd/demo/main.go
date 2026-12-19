package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"time"

	"connectrpc.com/connect"
	"github.com/xiangma9712/facet/examples/commerce/core"
	"github.com/xiangma9712/facet/examples/commerce/gen/mcpbff"
	"github.com/xiangma9712/facet/examples/commerce/gen/webbff"
	"github.com/xiangma9712/facet/gen/proto/examples/commerce/v1/commercev1connect"
	"github.com/xiangma9712/facet/pkg/auth"
	"github.com/xiangma9712/facet/pkg/authz"
	"github.com/xiangma9712/facet/pkg/runtime"
)

func main() {
	// 1. Provision distinct Ed25519 keys per Surface (blast-radius isolation).
	webPub, webPriv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	mcpPub, mcpPriv, err := ed25519.GenerateKey(rand.Reader)
	must(err)

	// 2. Boot Core ConnectRPC Server with unified Verifier, Pluggable Authorizer,
	//    Default-Deny Proto Rules, AI Agent Policy, and Context Witness Guard.
	store := core.NewDemoStore()
	authorizer := store.Authorizer()
	verifier := auth.NewVerifier("commerce-core", map[string]auth.TrustedIssuer{
		"web-bff": {
			PublicKey:      webPub,
			AllowedSurface: auth.SurfaceWeb,
			ScopeCeiling:   webbff.ScopeCeiling(),
		},
		"mcp-bff": {
			PublicKey:      mcpPub,
			AllowedSurface: auth.SurfaceMCP,
			ScopeCeiling:   mcpbff.ScopeCeiling(),
		},
	})

	coreInterceptor := authz.NewCoreInterceptor(verifier, authorizer, authz.NewProtoRuleResolver())
	coreOpts := connect.WithInterceptors(coreInterceptor)

	svc := &core.Service{Store: store}
	coreMux := http.NewServeMux()
	coreMux.Handle(commercev1connect.NewOrderServiceHandler(svc, coreOpts))
	coreMux.Handle(commercev1connect.NewCustomerServiceHandler(svc, coreOpts))
	coreMux.Handle(commercev1connect.NewShippingServiceHandler(svc, coreOpts))
	coreSrv := httptest.NewServer(coreMux)
	defer coreSrv.Close()

	// 3. Create Connect clients that automatically propagate exchanged internal tokens.
	clientOpts := connect.WithInterceptors(auth.NewOutboundTokenInterceptor())
	orderClient := commercev1connect.NewOrderServiceClient(coreSrv.Client(), coreSrv.URL, clientOpts)
	customerClient := commercev1connect.NewCustomerServiceClient(coreSrv.Client(), coreSrv.URL, clientOpts)
	shippingClient := commercev1connect.NewShippingServiceClient(coreSrv.Client(), coreSrv.URL, clientOpts)

	// 4. Boot generated Web BFF (Session -> Ed25519 Token Exchange -> DAG + Capabilities).
	webExchanger := auth.NewLocalEd25519Exchanger("web-bff", auth.SurfaceWeb, "commerce-core", webPriv, 60*time.Second, webbff.ScopeCeiling())
	webAdapter := auth.AuthAdapterFunc(func(_ context.Context, r *http.Request) (*auth.EdgeIdentity, error) {
		return &auth.EdgeIdentity{
			Subject:       "user:alice",
			TenantID:      "tenant_acme",
			GrantedScopes: []string{"orders:read", "orders:cancel", "orders:admin_delete", "customers:read", "shipping:read", "pii:read"},
		}, nil
	})
	web := webbff.NewBFF(webbff.Clients{
		OrderService:    orderClient,
		CustomerService: customerClient,
		ShippingService: shippingClient,
		Authorizer:      authorizer,
	}, webAdapter, webExchanger)
	webMux := http.NewServeMux()
	web.RegisterHTTP(webMux)
	webSrv := httptest.NewServer(webMux)
	defer webSrv.Close()

	// 5. Boot generated MCP Server (OAuth2 Delegated Agent -> Scope-Attenuated Token Exchange).
	mcpExchanger := auth.NewLocalEd25519Exchanger("mcp-bff", auth.SurfaceMCP, "commerce-core", mcpPriv, 60*time.Second, mcpbff.ScopeCeiling())
	mcpAdapter := auth.AuthAdapterFunc(func(_ context.Context, r *http.Request) (*auth.EdgeIdentity, error) {
		return &auth.EdgeIdentity{
			Subject: "user:alice",
			Actor: &auth.Actor{
				ID:       "agent:claude-desktop",
				Kind:     auth.ActorKindAIAgent,
				ClientID: "mcp-client-1",
			},
			TenantID: "tenant_acme",
			// Even if the user has pii:read & orders:admin_delete, MCP Token Exchange attenuates them!
			GrantedScopes: []string{"orders:read", "orders:cancel", "orders:admin_delete", "customers:read", "shipping:read", "pii:read"},
		}, nil
	})
	mcp := mcpbff.NewBFF(mcpbff.Clients{
		OrderService:    orderClient,
		CustomerService: customerClient,
		ShippingService: shippingClient,
	}, mcpAdapter, mcpExchanger)
	mcpRuntime := runtime.NewMCPServer("commerce-mcp", "0.1.0", mcpAdapter, mcpExchanger)
	mcp.RegisterMCP(mcpRuntime)
	mcpSrv := httptest.NewServer(mcpRuntime)
	defer mcpSrv.Close()

	fmt.Println("=== 1. Web BFF: GET /api/orders/ord_1 (Parallel+Sequential DAG + UI Capabilities) ===")
	resp, err := http.Get(webSrv.URL + "/api/orders/ord_1")
	must(err)
	printBody(resp)

	fmt.Println("\n=== 2. MCP Server: tools/list ===")
	printRPC(mcpSrv.URL, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)

	fmt.Println("\n=== 3. MCP Server: tools/call get_order_overview (Strict Pick, No PII/Margin) ===")
	printRPC(mcpSrv.URL, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_order_overview","arguments":{"order_id":"ord_1"}}}`)

	fmt.Println("\n=== 4. MCP Server: tools/call cancel_order WITHOUT user confirmation (Blocked by Core!) ===")
	printRPC(mcpSrv.URL, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_1","reason":"changed mind"}}}`)

	fmt.Println("\n=== 5. MCP Server: tools/call cancel_order WITH user_confirmed=true (Allowed!) ===")
	printRPC(mcpSrv.URL, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_1","reason":"changed mind"},"_meta":{"user_confirmed":true}}}`)
}

func printRPC(url, body string) {
	resp, err := http.Post(url, "application/json", bytes.NewBufferString(body))
	must(err)
	printBody(resp)
}

func printBody(resp *http.Response) {
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	must(err)
	var pretty bytes.Buffer
	if json.Indent(&pretty, raw, "", "  ") == nil {
		fmt.Printf("HTTP %d\n%s\n", resp.StatusCode, pretty.String())
	} else {
		fmt.Printf("HTTP %d\n%s\n", resp.StatusCode, string(raw))
	}
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
