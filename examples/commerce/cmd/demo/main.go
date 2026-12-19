package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/xiangma9712/facet/examples/commerce/core"
	"github.com/xiangma9712/facet/examples/commerce/gen/mcpbff"
	"github.com/xiangma9712/facet/examples/commerce/gen/webbff"
	"github.com/xiangma9712/facet/examples/commerce/webcustom"
	"github.com/xiangma9712/facet/gen/proto/examples/commerce/v1/commercev1connect"
	"github.com/xiangma9712/facet/pkg/auth"
	"github.com/xiangma9712/facet/pkg/authz"
	"github.com/xiangma9712/facet/pkg/runtime"
)

func main() {
	// 1. Provision distinct Ed25519 keys per Surface + a separate Host Confirmation key.
	webPub, webPriv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	mcpPub, mcpPriv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	confirmPub, confirmPriv, err := ed25519.GenerateKey(rand.Reader)
	must(err)

	// 2. Boot Core ConnectRPC Server.
	store := core.NewDemoStore()
	authorizer := store.Authorizer()
	verifier := auth.NewVerifier("commerce-core", map[string]auth.TrustedIssuer{
		"web-bff": {PublicKey: webPub, AllowedSurface: auth.SurfaceWeb, ScopeCeiling: webbff.ScopeCeiling()},
		"mcp-bff": {PublicKey: mcpPub, AllowedSurface: auth.SurfaceMCP, ScopeCeiling: mcpbff.ScopeCeiling()},
	})

	coreOpts := connect.WithInterceptors(authz.NewCoreInterceptor(verifier, authorizer, authz.NewProtoRuleResolver()))
	svc := &core.Service{Store: store}
	coreMux := http.NewServeMux()
	coreMux.Handle(commercev1connect.NewOrderServiceHandler(svc, coreOpts))
	coreMux.Handle(commercev1connect.NewCustomerServiceHandler(svc, coreOpts))
	coreMux.Handle(commercev1connect.NewShippingServiceHandler(svc, coreOpts))
	coreSrv := httptest.NewServer(coreMux)
	defer coreSrv.Close()

	clientOpts := connect.WithInterceptors(auth.NewOutboundTokenInterceptor())
	orderClient := commercev1connect.NewOrderServiceClient(coreSrv.Client(), coreSrv.URL, clientOpts)
	customerClient := commercev1connect.NewCustomerServiceClient(coreSrv.Client(), coreSrv.URL, clientOpts)
	shippingClient := commercev1connect.NewShippingServiceClient(coreSrv.Client(), coreSrv.URL, clientOpts)

	// 3. Boot generated Web BFF with ChainAdapters (Session Cookie OR Bearer) + Escape Hatch CustomHandlers.
	webExchanger := auth.NewLocalEd25519Exchanger("web-bff", auth.SurfaceWeb, "commerce-core", webPriv, 60*time.Second, webbff.ScopeCeiling())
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
		OrderService:    orderClient,
		CustomerService: customerClient,
		ShippingService: shippingClient,
		Authorizer:      authorizer,
	}, webAdapter, webExchanger, &webcustom.Handlers{})
	webMux := http.NewServeMux()
	web.RegisterHTTP(webMux)
	webSrv := httptest.NewServer(webMux)
	defer webSrv.Close()

	// 4. Boot generated MCP Server with RFC 9728 WWW-Authenticate Challenge + SignedConfirmationTicket.
	mcpExchanger := auth.NewLocalEd25519Exchanger("mcp-bff", auth.SurfaceMCP, "commerce-core", mcpPriv, 60*time.Second, mcpbff.ScopeCeiling())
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
	mcpRuntime.ConfirmationVerifier = &auth.SignedConfirmationTicket{PublicKey: confirmPub}
	mcp.RegisterMCP(mcpRuntime)
	mcpSrv := httptest.NewServer(mcpRuntime)
	defer mcpSrv.Close()

	fmt.Println("=== 1. Web BFF: GET /api/status (auth: public Escape Hatch) ===")
	doHTTP(http.MethodGet, webSrv.URL+"/api/status", "", "")

	fmt.Println("\n=== 2. Web BFF: GET /api/me (auth: optional, anonymous vs cookie) ===")
	doHTTP(http.MethodGet, webSrv.URL+"/api/me", "", "")
	doHTTPWithCookie(http.MethodGet, webSrv.URL+"/api/me", "session=alice-session", "")

	fmt.Println("\n=== 3. Web BFF: GET /api/orders/ord_1 (Parallel+Sequential DAG + UI Capabilities) ===")
	doHTTP(http.MethodGet, webSrv.URL+"/api/orders/ord_1", "Bearer alice-web-token", "")

	fmt.Println("\n=== 4. MCP Server: unauthenticated tools/call -> RFC 9728 WWW-Authenticate ===")
	doHTTP(http.MethodPost, mcpSrv.URL, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_order_overview","arguments":{"order_id":"ord_1"}}}`)

	fmt.Println("\n=== 5. MCP Server: cancel_order WITH TAMPERED confirmation ticket (Blocked!) ===")
	ticketForOrd1, err := auth.MintConfirmationTicket(confirmPriv, "user:alice", "cancel_order", json.RawMessage(`{"order_id":"ord_1","reason":"changed mind"}`), time.Minute)
	must(err)
	doHTTP(http.MethodPost, mcpSrv.URL, "Bearer mcp-alice-1", fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_2","reason":"tampered"},"_meta":{"confirmation_token":%q}}}`, ticketForOrd1))

	fmt.Println("\n=== 6. MCP Server: cancel_order WITH VALID signed confirmation ticket (Allowed!) ===")
	doHTTP(http.MethodPost, mcpSrv.URL, "Bearer mcp-alice-1", fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_1","reason":"changed mind"},"_meta":{"confirmation_token":%q}}}`, ticketForOrd1))

	fmt.Println("\n=== 7. Web BFF: POST /api/orders/bulk-cancel (Escape Hatch: Alice cancels ord_1, denied ord_2) ===")
	doHTTP(http.MethodPost, webSrv.URL+"/api/orders/bulk-cancel", "Bearer alice-web-token", `{"order_ids":["ord_1","ord_2"],"reason":"batch cleanup"}`)
}

func doHTTP(method, url, authzHdr, body string) {
	req, err := http.NewRequest(method, url, bytes.NewBufferString(body))
	must(err)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if authzHdr != "" {
		req.Header.Set("Authorization", authzHdr)
	}
	resp, err := http.DefaultClient.Do(req)
	must(err)
	printBody(resp)
}

func doHTTPWithCookie(method, url, cookieHdr, body string) {
	req, err := http.NewRequest(method, url, bytes.NewBufferString(body))
	must(err)
	req.Header.Set("Cookie", cookieHdr)
	resp, err := http.DefaultClient.Do(req)
	must(err)
	printBody(resp)
}

func printBody(resp *http.Response) {
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	must(err)
	if wa := resp.Header.Get("WWW-Authenticate"); wa != "" {
		fmt.Printf("WWW-Authenticate: %s\n", wa)
	}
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
