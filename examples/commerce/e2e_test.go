package commerce_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/xiangma9712/facet/examples/commerce/core"
	"github.com/xiangma9712/facet/examples/commerce/gen/mcpbff"
	"github.com/xiangma9712/facet/examples/commerce/gen/webbff"
	commercev1 "github.com/xiangma9712/facet/gen/proto/examples/commerce/v1"
	"github.com/xiangma9712/facet/gen/proto/examples/commerce/v1/commercev1connect"
	"github.com/xiangma9712/facet/pkg/auth"
	"github.com/xiangma9712/facet/pkg/authz"
	"github.com/xiangma9712/facet/pkg/runtime"
)

type testStack struct {
	svc        *core.Service
	webURL     string
	mcpURL     string
	coreClient commercev1connect.OrderServiceClient
	verifier   *auth.Verifier
	webPriv    ed25519.PrivateKey
	mcpPriv    ed25519.PrivateKey
	cleanup    func()
}

func newTestStack(t *testing.T) *testStack {
	t.Helper()

	webPub, webPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mcpPub, mcpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	store := core.NewDemoStore()
	authorizer := store.Authorizer()
	verifier := auth.NewVerifier("commerce-core", map[string]auth.TrustedIssuer{
		"web-bff": {PublicKey: webPub, AllowedSurface: auth.SurfaceWeb, ScopeCeiling: webbff.ScopeCeiling()},
		"mcp-bff": {PublicKey: mcpPub, AllowedSurface: auth.SurfaceMCP, ScopeCeiling: mcpbff.ScopeCeiling()},
	})

	svc := &core.Service{Store: store}
	coreOpts := connect.WithInterceptors(authz.NewCoreInterceptor(verifier, authorizer, authz.NewProtoRuleResolver()))
	coreMux := http.NewServeMux()
	coreMux.Handle(commercev1connect.NewOrderServiceHandler(svc, coreOpts))
	coreMux.Handle(commercev1connect.NewCustomerServiceHandler(svc, coreOpts))
	coreMux.Handle(commercev1connect.NewShippingServiceHandler(svc, coreOpts))
	coreSrv := httptest.NewServer(coreMux)

	clientOpts := connect.WithInterceptors(auth.NewOutboundTokenInterceptor())
	orderClient := commercev1connect.NewOrderServiceClient(coreSrv.Client(), coreSrv.URL, clientOpts)
	customerClient := commercev1connect.NewCustomerServiceClient(coreSrv.Client(), coreSrv.URL, clientOpts)
	shippingClient := commercev1connect.NewShippingServiceClient(coreSrv.Client(), coreSrv.URL, clientOpts)

	// Web BFF driven by X-Test-User & X-Test-Scopes headers for flexible testing.
	webExchanger := auth.NewLocalEd25519Exchanger("web-bff", auth.SurfaceWeb, "commerce-core", webPriv, 60*time.Second, webbff.ScopeCeiling())
	webAdapter := auth.AuthAdapterFunc(func(_ context.Context, r *http.Request) (*auth.EdgeIdentity, error) {
		sub := r.Header.Get("X-Test-User")
		if sub == "" {
			sub = "user:alice"
		}
		scopes := strings.Split(r.Header.Get("X-Test-Scopes"), ",")
		if len(scopes) == 1 && scopes[0] == "" {
			scopes = []string{"orders:read", "orders:cancel", "customers:read", "shipping:read", "pii:read"}
		}
		return &auth.EdgeIdentity{
			Subject:       sub,
			TenantID:      "tenant_acme",
			GrantedScopes: scopes,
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

	mcpExchanger := auth.NewLocalEd25519Exchanger("mcp-bff", auth.SurfaceMCP, "commerce-core", mcpPriv, 60*time.Second, mcpbff.ScopeCeiling())
	mcpAdapter := auth.AuthAdapterFunc(func(_ context.Context, _ *http.Request) (*auth.EdgeIdentity, error) {
		return &auth.EdgeIdentity{
			Subject:       "user:alice",
			Actor:         &auth.Actor{ID: "agent:claude", Kind: auth.ActorKindAIAgent},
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
	mcp.RegisterMCP(mcpRuntime)
	mcpSrv := httptest.NewServer(mcpRuntime)

	return &testStack{
		svc:        svc,
		webURL:     webSrv.URL,
		mcpURL:     mcpSrv.URL,
		coreClient: orderClient,
		verifier:   verifier,
		webPriv:    webPriv,
		mcpPriv:    mcpPriv,
		cleanup: func() {
			mcpSrv.Close()
			webSrv.Close()
			coreSrv.Close()
		},
	}
}

func TestWebBFF_DAGProjectionCapabilitiesAndAuthz(t *testing.T) {
	st := newTestStack(t)
	defer st.cleanup()

	// 1. Alice with pii:read gets order summary, email, shipping, capabilities — never internal_margin_bps.
	resp, err := http.Get(st.webURL + "/api/orders/ord_1")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(raw))
	}
	if strings.Contains(string(raw), "internal_margin_bps") || strings.Contains(string(raw), "ssn") {
		t.Fatalf("internal fields leaked to web response: %s", string(raw))
	}
	var page webbff.GetOrderPageOutput
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatal(err)
	}
	if page.Order.Id != "ord_1" || page.CustomerName != "Alice Tanaka" || page.ShippingState != "IN_TRANSIT" {
		t.Fatalf("unexpected page payload: %+v", page)
	}
	if page.CustomerEmail == nil || *page.CustomerEmail != "alice@example.com" {
		t.Fatalf("expected email when pii:read granted, got %v", page.CustomerEmail)
	}
	if !page.CanCancel || page.CanDelete {
		t.Fatalf("expected can_cancel=true, can_delete=false, got %v/%v", page.CanCancel, page.CanDelete)
	}

	// 2. Without pii:read, customer_email is redacted/omitted automatically.
	req, _ := http.NewRequest(http.MethodGet, st.webURL+"/api/orders/ord_1", nil)
	req.Header.Set("X-Test-Scopes", "orders:read,customers:read,shipping:read")
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if strings.Contains(string(raw2), "alice@example.com") {
		t.Fatalf("email should be redacted without pii:read: %s", string(raw2))
	}

	// 3. Cross-user access (Bob requesting Alice's order) is blocked by Core Authz.
	req3, _ := http.NewRequest(http.MethodGet, st.webURL+"/api/orders/ord_1", nil)
	req3.Header.Set("X-Test-User", "user:bob")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-user access, got %d", resp3.StatusCode)
	}
}

func TestMCP_CoarseToolAndConfirmationPolicy(t *testing.T) {
	st := newTestStack(t)
	defer st.cleanup()

	// 0. tools/list returns both compiled tools with behavioral annotations and JSON schemas.
	listRes := callMCP(t, st.mcpURL, `{"jsonrpc":"2.0","id":0,"method":"tools/list"}`)
	if !strings.Contains(listRes, `"name":"get_order_overview"`) || !strings.Contains(listRes, `"readOnlyHint":true`) || !strings.Contains(listRes, `"destructiveHint":true`) {
		t.Fatalf("unexpected tools/list payload: %s", listRes)
	}

	// 1. tools/call get_order_overview returns concise summary without PII or internal fields.
	res1 := callMCP(t, st.mcpURL, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_order_overview","arguments":{"order_id":"ord_1"}}}`)
	if strings.Contains(res1, "alice@example.com") || strings.Contains(res1, "internal_margin_bps") {
		t.Fatalf("sensitive field leaked in MCP tool output: %s", res1)
	}
	if !strings.Contains(res1, "Alice Tanaka") || !strings.Contains(res1, "IN_TRANSIT") {
		t.Fatalf("missing expected summary data in MCP response: %s", res1)
	}

	// 2. tools/call cancel_order WITHOUT user confirmation is blocked at Core by AI_AGENT_POLICY_REQUIRE_CONFIRMATION.
	res2 := callMCP(t, st.mcpURL, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_1","reason":"test"}}}`)
	if !strings.Contains(res2, `"isError":true`) || !strings.Contains(res2, "requires explicit user confirmation") {
		t.Fatalf("expected Core to reject unconfirmed AI agent cancel, got: %s", res2)
	}

	// 3. tools/call cancel_order WITH _meta.user_confirmed=true succeeds!
	res3 := callMCP(t, st.mcpURL, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_1","reason":"confirmed"},"_meta":{"user_confirmed":true}}}`)
	if strings.Contains(res3, `"isError":true`) || !strings.Contains(res3, "CANCELLED") {
		t.Fatalf("expected confirmed cancel_order to succeed, got: %s", res3)
	}
}

func TestTokenExchange_SurfacePinningAndScopeCeilingDefenseInDepth(t *testing.T) {
	st := newTestStack(t)
	defer st.cleanup()

	// Even if mcp-bff's private key is compromised and tries to mint a Web surface token, Core Verifier rejects it.
	forgedWebExchanger := auth.NewLocalEd25519Exchanger("mcp-bff", auth.SurfaceWeb, "commerce-core", st.mcpPriv, time.Minute, nil)
	tok, _, err := forgedWebExchanger.Exchange(&auth.EdgeIdentity{Subject: "user:alice", GrantedScopes: []string{"orders:read"}}, auth.ExchangeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.verifier.Verify(tok); !errors.Is(err, auth.ErrSurfaceMismatch) {
		t.Fatalf("expected ErrSurfaceMismatch, got: %v", err)
	}

	// Even if mcp-bff's private key tries to mint a scope above its ceiling, Core Verifier rejects it.
	forgedScopeExchanger := auth.NewLocalEd25519Exchanger("mcp-bff", auth.SurfaceMCP, "commerce-core", st.mcpPriv, time.Minute, nil)
	tok2, _, err := forgedScopeExchanger.Exchange(&auth.EdgeIdentity{Subject: "user:alice", GrantedScopes: []string{"orders:admin_delete"}}, auth.ExchangeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.verifier.Verify(tok2); !errors.Is(err, auth.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation, got: %v", err)
	}
}

func TestCoreContextWitness_BlocksMissingResourceCheck(t *testing.T) {
	st := newTestStack(t)
	defer st.cleanup()

	// Simulate a developer bug where GetOrder forgets to call authz.Require.
	st.svc.SkipAuthzCheckForTest = true

	webExchanger := auth.NewLocalEd25519Exchanger("web-bff", auth.SurfaceWeb, "commerce-core", st.webPriv, time.Minute, webbff.ScopeCeiling())
	tok, _, err := webExchanger.Exchange(&auth.EdgeIdentity{Subject: "user:alice", GrantedScopes: []string{"orders:read"}}, auth.ExchangeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := auth.ContextWithRawToken(context.Background(), tok)
	_, err = st.coreClient.GetOrder(ctx, connect.NewRequest(&commercev1.GetOrderRequest{Id: "ord_1"}))
	if err == nil {
		t.Fatal("expected Context Witness Guard to block response when authz.Require was skipped")
	}
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodeInternal || !strings.Contains(ce.Message(), "authz witness violation") {
		t.Fatalf("expected CodeInternal authz witness violation, got: %v", err)
	}
}

func callMCP(t *testing.T, url, payload string) string {
	t.Helper()
	resp, err := http.Post(url, "application/json", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}
