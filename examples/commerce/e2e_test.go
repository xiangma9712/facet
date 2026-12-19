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
	"github.com/xiangma9712/facet/examples/commerce/webcustom"
	commercev1 "github.com/xiangma9712/facet/gen/proto/examples/commerce/v1"
	"github.com/xiangma9712/facet/gen/proto/examples/commerce/v1/commercev1connect"
	"github.com/xiangma9712/facet/pkg/auth"
	"github.com/xiangma9712/facet/pkg/authz"
	"github.com/xiangma9712/facet/pkg/runtime"
)

type testStack struct {
	svc         *core.Service
	webURL      string
	mcpURL      string
	coreClient  commercev1connect.OrderServiceClient
	verifier    *auth.Verifier
	webPriv     ed25519.PrivateKey
	mcpPriv     ed25519.PrivateKey
	confirmPriv ed25519.PrivateKey
	cleanup     func()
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
	confirmPub, confirmPriv, err := ed25519.GenerateKey(rand.Reader)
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

	// Web BFF using ChainAdapters: Cookie adapter + Header adapter.
	webExchanger := auth.NewLocalEd25519Exchanger("web-bff", auth.SurfaceWeb, "commerce-core", webPriv, 60*time.Second, webbff.ScopeCeiling())
	webAdapter := auth.ChainAdapters([]auth.AuthAdapter{
		auth.AuthAdapterFunc(func(_ context.Context, r *http.Request) (*auth.EdgeIdentity, error) {
			c, err := r.Cookie("session")
			if err != nil {
				return nil, auth.ErrNoCredentials
			}
			if c.Value != "alice-session" {
				return nil, errors.New("bad session cookie")
			}
			return &auth.EdgeIdentity{
				Subject:       "user:alice",
				TenantID:      "tenant_acme",
				GrantedScopes: []string{"orders:read", "orders:cancel", "customers:read", "shipping:read", "pii:read"},
			}, nil
		}),
		auth.AuthAdapterFunc(func(_ context.Context, r *http.Request) (*auth.EdgeIdentity, error) {
			sub := r.Header.Get("X-Test-User")
			if sub == "" {
				return nil, auth.ErrNoCredentials
			}
			if sub == "invalid" {
				return nil, errors.New("invalid test token")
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

	// MCP Server with RFC 9728 ChallengeError + SignedConfirmationTicket.
	mcpExchanger := auth.NewLocalEd25519Exchanger("mcp-bff", auth.SurfaceMCP, "commerce-core", mcpPriv, 60*time.Second, mcpbff.ScopeCeiling())
	mcpAdapter := auth.AuthAdapterFunc(func(_ context.Context, r *http.Request) (*auth.EdgeIdentity, error) {
		hdr := r.Header.Get("Authorization")
		if hdr == "" {
			return nil, auth.NewMCPBearerChallenge("https://api.example.com/.well-known/oauth-protected-resource", "", "OAuth bearer token required")
		}
		if hdr != "Bearer mcp-alice-token" {
			return nil, auth.NewMCPBearerChallenge("https://api.example.com/.well-known/oauth-protected-resource", "invalid_token", "invalid token")
		}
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
	mcpRuntime.ConfirmationVerifier = &auth.SignedConfirmationTicket{PublicKey: confirmPub}
	mcp.RegisterMCP(mcpRuntime)
	mcpSrv := httptest.NewServer(mcpRuntime)

	return &testStack{
		svc:         svc,
		webURL:      webSrv.URL,
		mcpURL:      mcpSrv.URL,
		coreClient:  orderClient,
		verifier:    verifier,
		webPriv:     webPriv,
		mcpPriv:     mcpPriv,
		confirmPriv: confirmPriv,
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

	// 1. Alice via Session Cookie (ChainAdapters #1) gets order summary, email, shipping, capabilities.
	req, _ := http.NewRequest(http.MethodGet, st.webURL+"/api/orders/ord_1", nil)
	req.Header.Set("Cookie", "session=alice-session")
	resp, err := http.DefaultClient.Do(req)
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

	// 2. Without pii:read (ChainAdapters #2 via header), customer_email is redacted automatically.
	req2, _ := http.NewRequest(http.MethodGet, st.webURL+"/api/orders/ord_1", nil)
	req2.Header.Set("X-Test-User", "user:alice")
	req2.Header.Set("X-Test-Scopes", "orders:read,customers:read,shipping:read")
	resp2, err := http.DefaultClient.Do(req2)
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

func TestWebBFF_EscapeHatchAndAuthModes(t *testing.T) {
	st := newTestStack(t)
	defer st.cleanup()

	// 1. auth: public succeeds without any credentials.
	resp, err := http.Get(st.webURL + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"status":"ok"`) {
		t.Fatalf("expected 200 ok for public status, got %d: %s", resp.StatusCode, string(raw))
	}

	// 2. auth: optional returns anonymous state when unauthenticated.
	resp2, err := http.Get(st.webURL + "/api/me")
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(raw2), `"authenticated":false`) {
		t.Fatalf("expected anonymous 200 for optional auth, got %d: %s", resp2.StatusCode, string(raw2))
	}

	// 3. auth: optional returns authenticated principal when cookie is present.
	req3, _ := http.NewRequest(http.MethodGet, st.webURL+"/api/me", nil)
	req3.Header.Set("Cookie", "session=alice-session")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	raw3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK || !strings.Contains(string(raw3), `"subject":"user:alice"`) {
		t.Fatalf("expected authenticated user:alice, got %d: %s", resp3.StatusCode, string(raw3))
	}

	// 4. auth: optional STILL rejects malformed/invalid credentials (no silent downgrade).
	req4, _ := http.NewRequest(http.MethodGet, st.webURL+"/api/me", nil)
	req4.Header.Set("Cookie", "session=forged-cookie")
	resp4, err := http.DefaultClient.Do(req4)
	if err != nil {
		t.Fatal(err)
	}
	resp4.Body.Close()
	if resp4.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on invalid cookie even for optional auth, got %d", resp4.StatusCode)
	}

	// 5. Escape Hatch custom handler: bulk_cancel_orders cancels Alice's ord_1, fails on Bob's ord_2 via Core Authz.
	req5, _ := http.NewRequest(http.MethodPost, st.webURL+"/api/orders/bulk-cancel", bytes.NewBufferString(`{"order_ids":["ord_1","ord_2"],"reason":"bulk"}`))
	req5.Header.Set("Cookie", "session=alice-session")
	req5.Header.Set("Content-Type", "application/json")
	resp5, err := http.DefaultClient.Do(req5)
	if err != nil {
		t.Fatal(err)
	}
	raw5, _ := io.ReadAll(resp5.Body)
	resp5.Body.Close()
	if resp5.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from bulk_cancel_orders, got %d: %s", resp5.StatusCode, string(raw5))
	}
	var out webbff.BulkCancelOrdersOutput
	if err := json.Unmarshal(raw5, &out); err != nil {
		t.Fatal(err)
	}
	if out.CancelledCount != 1 || len(out.FailedIds) != 1 || out.FailedIds[0] != "ord_2" {
		t.Fatalf("unexpected bulk cancel result: %+v", out)
	}
}

func TestMCP_ChallengeConfirmationTicketAndCoarseTool(t *testing.T) {
	st := newTestStack(t)
	defer st.cleanup()

	// 0. Unauthenticated tools/call returns HTTP 401 with RFC 9728 WWW-Authenticate header.
	unauthResp, unauthBody := callMCPWithResp(t, st.mcpURL, "", `{"jsonrpc":"2.0","id":0,"method":"tools/call","params":{"name":"get_order_overview","arguments":{"order_id":"ord_1"}}}`)
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated MCP call, got %d: %s", unauthResp.StatusCode, unauthBody)
	}
	if wa := unauthResp.Header.Get("WWW-Authenticate"); !strings.Contains(wa, `resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"`) {
		t.Fatalf("expected RFC 9728 WWW-Authenticate header, got %q", wa)
	}

	// 1. tools/list returns both compiled tools with behavioral annotations.
	_, listRes := callMCPWithResp(t, st.mcpURL, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if !strings.Contains(listRes, `"name":"get_order_overview"`) || !strings.Contains(listRes, `"readOnlyHint":true`) || !strings.Contains(listRes, `"destructiveHint":true`) {
		t.Fatalf("unexpected tools/list payload: %s", listRes)
	}

	// 2. tools/call get_order_overview returns concise summary without PII or internal fields.
	_, res1 := callMCPWithResp(t, st.mcpURL, "Bearer mcp-alice-token", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_order_overview","arguments":{"order_id":"ord_1"}}}`)
	if strings.Contains(res1, "alice@example.com") || strings.Contains(res1, "internal_margin_bps") {
		t.Fatalf("sensitive field leaked in MCP tool output: %s", res1)
	}
	if !strings.Contains(res1, "Alice Tanaka") || !strings.Contains(res1, "IN_TRANSIT") {
		t.Fatalf("missing expected summary data in MCP response: %s", res1)
	}

	// 3. cancel_order WITHOUT confirmation ticket is blocked by Core AI_AGENT_POLICY_REQUIRE_CONFIRMATION.
	_, res2 := callMCPWithResp(t, st.mcpURL, "Bearer mcp-alice-token", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_1","reason":"test"}}}`)
	if !strings.Contains(res2, `"isError":true`) || !strings.Contains(res2, "requires explicit user confirmation") {
		t.Fatalf("expected Core to reject unconfirmed AI agent cancel, got: %s", res2)
	}

	// 4. cancel_order WITH TAMPERED confirmation ticket (signed for ord_1, replayed for ord_2) is rejected!
	ticket, err := auth.MintConfirmationTicket(st.confirmPriv, "user:alice", "cancel_order", json.RawMessage(`{"order_id":"ord_1","reason":"confirmed"}`), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, resTampered := callMCPWithResp(t, st.mcpURL, "Bearer mcp-alice-token", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_2","reason":"confirmed"},"_meta":{"confirmation_token":"`+ticket+`"}}}`)
	if !strings.Contains(resTampered, `"isError":true`) || !strings.Contains(resTampered, "arguments tampered") {
		t.Fatalf("expected SignedConfirmationTicket to reject tampered arguments, got: %s", resTampered)
	}

	// 5. cancel_order WITH VALID signed confirmation ticket succeeds!
	_, res3 := callMCPWithResp(t, st.mcpURL, "Bearer mcp-alice-token", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_1","reason":"confirmed"},"_meta":{"confirmation_token":"`+ticket+`"}}}`)
	if strings.Contains(res3, `"isError":true`) || !strings.Contains(res3, "CANCELLED") {
		t.Fatalf("expected confirmed cancel_order to succeed, got: %s", res3)
	}
}

func TestTokenExchange_SurfacePinningAndScopeCeilingDefenseInDepth(t *testing.T) {
	st := newTestStack(t)
	defer st.cleanup()

	forgedWebExchanger := auth.NewLocalEd25519Exchanger("mcp-bff", auth.SurfaceWeb, "commerce-core", st.mcpPriv, time.Minute, nil)
	tok, _, err := forgedWebExchanger.Exchange(&auth.EdgeIdentity{Subject: "user:alice", GrantedScopes: []string{"orders:read"}}, auth.ExchangeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.verifier.Verify(tok); !errors.Is(err, auth.ErrSurfaceMismatch) {
		t.Fatalf("expected ErrSurfaceMismatch, got: %v", err)
	}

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

func callMCPWithResp(t *testing.T, url, authHdr, payload string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if authHdr != "" {
		req.Header.Set("Authorization", authHdr)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}
