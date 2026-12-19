package commerce_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/xiangma9712/facet/examples/commerce/core"
	"github.com/xiangma9712/facet/examples/commerce/gen/mcpbff"
	"github.com/xiangma9712/facet/examples/commerce/gen/webbff"
	"github.com/xiangma9712/facet/examples/commerce/webcustom"
	commercev1 "github.com/xiangma9712/facet/gen/proto/examples/commerce/v1"
	"github.com/xiangma9712/facet/gen/proto/examples/commerce/v1/commercev1connect"
	"github.com/xiangma9712/facet/gen/proto/facet/authz/v1/authzv1connect"
	"github.com/xiangma9712/facet/pkg/auth"
	_ "github.com/xiangma9712/facet/pkg/auth/pqc"
	"github.com/xiangma9712/facet/pkg/authz"
	"github.com/xiangma9712/facet/pkg/runtime"
	"github.com/xiangma9712/facet/pkg/tracectx"
)

type testStack struct {
	svc         *core.Service
	webURL      string
	mcpURL      string
	coreClient  commercev1connect.OrderServiceClient
	verifier    *auth.Verifier
	webKeys     *auth.RotatingKeyManager
	mcpKeys     *auth.RotatingKeyManager
	confirmKeys *auth.RotatingKeyManager
	auditMu     sync.Mutex
	auditEvents []authz.AuditEvent
	stepMu      sync.Mutex
	stepEvents  []runtime.StepEvent
	cleanup     func()
}

func newTestStack(t *testing.T) *testStack {
	t.Helper()

	webKeys, err := auth.NewRotatingKeyManager() // default ES384
	if err != nil {
		t.Fatal(err)
	}
	mcpKeys, err := auth.NewRotatingKeyManager(auth.WithAlgorithm(auth.AlgMLDSA65)) // PQC opt-in
	if err != nil {
		t.Fatal(err)
	}
	confirmKeys, err := auth.NewRotatingKeyManager()
	if err != nil {
		t.Fatal(err)
	}

	webJWKSSrv := httptest.NewServer(webKeys.JWKSHandler())
	mcpJWKSSrv := httptest.NewServer(mcpKeys.JWKSHandler())

	webProvider := auth.NewRemoteJWKSProvider(webJWKSSrv.URL, webJWKSSrv.Client())
	webProvider.RefreshCooldown = 0
	mcpProvider := auth.NewRemoteJWKSProvider(mcpJWKSSrv.URL, mcpJWKSSrv.Client())
	mcpProvider.RefreshCooldown = 0

	if err := webProvider.Warmup(context.Background()); err != nil || !webProvider.Ready() {
		t.Fatalf("webProvider warmup failed (ready=%v): %v", webProvider.Ready(), err)
	}
	if err := mcpProvider.Warmup(context.Background()); err != nil || !mcpProvider.Ready() {
		t.Fatalf("mcpProvider warmup failed (ready=%v): %v", mcpProvider.Ready(), err)
	}

	ts := &testStack{
		webKeys:     webKeys,
		mcpKeys:     mcpKeys,
		confirmKeys: confirmKeys,
	}

	store := core.NewDemoStore()
	authorizer := store.Authorizer()
	verifier := auth.NewVerifier("commerce-core", map[string]auth.TrustedIssuer{
		"web-bff": {KeyProvider: webProvider, AllowedSurface: auth.SurfaceWeb, ScopeCeiling: webbff.ScopeCeiling(), AllowedAlgs: []auth.SigningAlgorithm{auth.AlgES384}},
		"mcp-bff": {KeyProvider: mcpProvider, AllowedSurface: auth.SurfaceMCP, ScopeCeiling: mcpbff.ScopeCeiling(), AllowedAlgs: []auth.SigningAlgorithm{auth.AlgMLDSA65}},
	})
	ts.verifier = verifier

	auditSink := authz.AuditSinkFunc(func(_ context.Context, evt authz.AuditEvent) {
		ts.auditMu.Lock()
		ts.auditEvents = append(ts.auditEvents, evt)
		ts.auditMu.Unlock()
	})

	svc := &core.Service{Store: store}
	ts.svc = svc
	coreOpts := connect.WithInterceptors(
		authz.NewCoreInterceptor(verifier, authorizer, authz.NewProtoRuleResolver(), authz.WithAuditSink(auditSink)),
	)
	coreMux := http.NewServeMux()
	coreMux.Handle(commercev1connect.NewOrderServiceHandler(svc, coreOpts))
	coreMux.Handle(commercev1connect.NewCustomerServiceHandler(svc, coreOpts))
	coreMux.Handle(commercev1connect.NewShippingServiceHandler(svc, coreOpts))
	coreMux.Handle(authzv1connect.NewCapabilityServiceHandler(authz.NewCapabilityServer(authorizer), coreOpts))

	// Core serves native gRPC over HTTP/2 (h2c).
	coreSrv := httptest.NewServer(runtime.NewGRPCServerHandler(coreMux))

	h2cClient := runtime.NewH2CClient()
	grpcOpts := runtime.NewGRPCClientOptions()
	orderClient := commercev1connect.NewOrderServiceClient(h2cClient, coreSrv.URL, grpcOpts...)
	customerClient := commercev1connect.NewCustomerServiceClient(h2cClient, coreSrv.URL, grpcOpts...)
	shippingClient := commercev1connect.NewShippingServiceClient(h2cClient, coreSrv.URL, grpcOpts...)
	capClient := authzv1connect.NewCapabilityServiceClient(h2cClient, coreSrv.URL, grpcOpts...)
	ts.coreClient = orderClient

	// Web BFF using ChainAdapters (Cookie + Header), gRPC CapabilityService client, and StepObserver.
	webExchanger := auth.NewLocalTokenExchanger("web-bff", auth.SurfaceWeb, "commerce-core", webKeys, 60*time.Second, webbff.ScopeCeiling())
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
		OrderService:      orderClient,
		CustomerService:   customerClient,
		ShippingService:   shippingClient,
		CapabilityService: capClient,
	}, webAdapter, webExchanger, &webcustom.Handlers{})
	web.Observer = runtime.StepObserverFunc(func(_ context.Context, evt runtime.StepEvent) {
		ts.stepMu.Lock()
		ts.stepEvents = append(ts.stepEvents, evt)
		ts.stepMu.Unlock()
	})
	webMux := http.NewServeMux()
	web.RegisterHTTP(webMux)
	webSrv := httptest.NewServer(webMux)
	ts.webURL = webSrv.URL

	// MCP Server with ML-DSA-65 PQC Token Exchange + RFC 9728 ChallengeError + one-time SignedConfirmationTicket.
	mcpExchanger := auth.NewLocalTokenExchanger("mcp-bff", auth.SurfaceMCP, "commerce-core", mcpKeys, 60*time.Second, mcpbff.ScopeCeiling())
	mcpAdapter := auth.AuthAdapterFunc(func(_ context.Context, r *http.Request) (*auth.EdgeIdentity, error) {
		hdr := r.Header.Get("Authorization")
		if hdr == "" {
			return nil, auth.NewMCPBearerChallenge("https://api.example.com/.well-known/oauth-protected-resource", "", "OAuth bearer token required")
		}
		if hdr == "Bearer mcp-readonly-token" {
			return &auth.EdgeIdentity{
				Subject:       "user:alice",
				Actor:         &auth.Actor{ID: "agent:claude-ro", Kind: auth.ActorKindAIAgent},
				TenantID:      "tenant_acme",
				GrantedScopes: []string{"orders:read", "customers:read", "shipping:read"},
			}, nil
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
	mcpRuntime.ConfirmationVerifier = &auth.SignedConfirmationTicket{
		KeyProvider: confirmKeys,
		NonceStore:  auth.NewInMemoryNonceStore(),
	}
	mcp.RegisterMCP(mcpRuntime)
	mcpSrv := httptest.NewServer(mcpRuntime)
	ts.mcpURL = mcpSrv.URL

	ts.cleanup = func() {
		mcpSrv.Close()
		webSrv.Close()
		coreSrv.Close()
		mcpJWKSSrv.Close()
		webJWKSSrv.Close()
	}
	return ts
}

func TestWebBFF_ListOrdersQueryAndPagination(t *testing.T) {
	st := newTestStack(t)
	defer st.cleanup()

	// Alice owns ord_1 (CONFIRMED), ord_3 (CONFIRMED), ord_4 (SHIPPED); Bob owns ord_2.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, st.webURL+"/api/orders?status=CONFIRMED&limit=1", nil)
	req.Header.Set("Cookie", "session=alice-session")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(raw))
	}
	var page1 webbff.ListOrdersOutput
	if err := json.Unmarshal(raw, &page1); err != nil {
		t.Fatal(err)
	}
	if len(page1.Orders) != 1 || page1.Orders[0].Id != "ord_1" || page1.NextCursor != "ord_1" {
		t.Fatalf("unexpected page1: %+v", page1)
	}

	// Page 2 using next_cursor returns ord_3 and empty next_cursor.
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, st.webURL+"/api/orders?status=CONFIRMED&limit=1&cursor="+page1.NextCursor, nil)
	req2.Header.Set("Cookie", "session=alice-session")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	var page2 webbff.ListOrdersOutput
	if err := json.Unmarshal(raw2, &page2); err != nil {
		t.Fatal(err)
	}
	if len(page2.Orders) != 1 || page2.Orders[0].Id != "ord_3" || page2.NextCursor != "" {
		t.Fatalf("unexpected page2: %+v", page2)
	}
}

func TestWebBFF_DAGProjectionRemoteCapabilitiesAndAudit(t *testing.T) {
	st := newTestStack(t)
	defer st.cleanup()

	const incomingTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const incomingSpanID = "00f067aa0ba902b7"
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, st.webURL+"/api/orders/ord_1", nil)
	req.Header.Set("Cookie", "session=alice-session")
	req.Header.Set(tracectx.TraceparentHeader, "00-"+incomingTraceID+"-"+incomingSpanID+"-01")
	req.Header.Set(tracectx.TracestateHeader, "facet=demo")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(raw))
	}
	respTP := resp.Header.Get(tracectx.TraceparentHeader)
	respSC, ok := tracectx.ParseTraceparent(respTP)
	if !ok {
		t.Fatalf("expected valid W3C traceparent header on response, got %q", respTP)
	}
	if respSC.TraceID != incomingTraceID {
		t.Fatalf("expected response trace_id %s, got %s", incomingTraceID, respSC.TraceID)
	}
	if respSC.SpanID == incomingSpanID {
		t.Fatalf("expected response span_id to be a fresh child span, got %s", respSC.SpanID)
	}
	if resp.Header.Get(tracectx.TracestateHeader) != "facet=demo" {
		t.Fatalf("expected tracestate preserved on response, got %q", resp.Header.Get(tracectx.TracestateHeader))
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
		t.Fatalf("expected remote gRPC capabilities can_cancel=true, can_delete=false, got %v/%v", page.CanCancel, page.CanDelete)
	}

	// Verify AuditSink captured all 4 gRPC calls (GetOrder, GetShippingStatus, GetCustomer, EvaluateCapabilities)
	// with matching W3C TraceID, 4 distinct child SpanIDs, non-empty ParentSpanIDs, and SurfaceWeb!
	st.auditMu.Lock()
	evts := append([]authz.AuditEvent(nil), st.auditEvents...)
	st.auditMu.Unlock()
	if len(evts) != 4 {
		t.Fatalf("expected 4 audit events (including remote CapabilityService gRPC), got %d", len(evts))
	}
	seenSpans := make(map[string]bool, len(evts))
	for _, e := range evts {
		if e.Surface != auth.SurfaceWeb || e.Subject != "user:alice" || e.TraceID != incomingTraceID || !e.Allowed {
			t.Fatalf("unexpected audit event: %+v", e)
		}
		if e.SpanID == "" || e.ParentSpanID == "" {
			t.Fatalf("expected non-empty span_id and parent_span_id on audit event: %+v", e)
		}
		if seenSpans[e.SpanID] {
			t.Fatalf("expected distinct span_id per Core gRPC call, duplicate %s in %+v", e.SpanID, evts)
		}
		seenSpans[e.SpanID] = true
	}

	// Without pii:read, customer_email is redacted automatically.
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, st.webURL+"/api/orders/ord_1", nil)
	req2.Header.Set("X-Test-User", "user:alice")
	req2.Header.Set("X-Test-Scopes", "orders:read,customers:read,shipping:read")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if strings.Contains(string(raw2), "alice@example.com") {
		t.Fatalf("email should be redacted without pii:read: %s", string(raw2))
	}

	// Cross-user access (Bob requesting Alice's order) is blocked by Core Authz.
	req3, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, st.webURL+"/api/orders/ord_1", nil)
	req3.Header.Set("X-Test-User", "user:bob")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-user access, got %d", resp3.StatusCode)
	}
}

func TestWebBFF_EscapeHatchAuthModesAndSanitizedInternalError(t *testing.T) {
	st := newTestStack(t)
	defer st.cleanup()

	// 1. auth: public succeeds without credentials.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, st.webURL+"/api/status", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"status":"ok"`) {
		t.Fatalf("expected 200 ok for public status, got %d: %s", resp.StatusCode, string(raw))
	}

	// 2. auth: optional returns anonymous state when unauthenticated.
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, st.webURL+"/api/me", nil)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(raw2), `"authenticated":false`) {
		t.Fatalf("expected anonymous 200 for optional auth, got %d: %s", resp2.StatusCode, string(raw2))
	}

	// 3. auth: optional returns authenticated principal when cookie is present.
	req3, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, st.webURL+"/api/me", nil)
	req3.Header.Set("Cookie", "session=alice-session")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	raw3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK || !strings.Contains(string(raw3), `"subject":"user:alice"`) {
		t.Fatalf("expected authenticated user:alice, got %d: %s", resp3.StatusCode, string(raw3))
	}

	// 4. auth: optional still rejects malformed/invalid credentials.
	req4, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, st.webURL+"/api/me", nil)
	req4.Header.Set("Cookie", "session=forged-cookie")
	resp4, err := http.DefaultClient.Do(req4)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp4.Body.Close()
	if resp4.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on invalid cookie even for optional auth, got %d", resp4.StatusCode)
	}

	// 5. Escape Hatch custom handler: bulk_cancel_orders cancels Alice's ord_1, fails on Bob's ord_2 via Core Authz.
	req5, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, st.webURL+"/api/orders/bulk-cancel", bytes.NewBufferString(`{"order_ids":["ord_1","ord_2"],"reason":"bulk"}`))
	req5.Header.Set("Cookie", "session=alice-session")
	req5.Header.Set("Content-Type", "application/json")
	resp5, err := http.DefaultClient.Do(req5)
	if err != nil {
		t.Fatal(err)
	}
	raw5, _ := io.ReadAll(resp5.Body)
	_ = resp5.Body.Close()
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

	// 6. Error sanitization: when Core returns CodeInternal (witness violation), HTTP BFF hides internal details!
	st.svc.SkipAuthzCheckForTest = true
	req6, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, st.webURL+"/api/orders/ord_1", nil)
	req6.Header.Set("Cookie", "session=alice-session")
	resp6, err := http.DefaultClient.Do(req6)
	if err != nil {
		t.Fatal(err)
	}
	raw6, _ := io.ReadAll(resp6.Body)
	_ = resp6.Body.Close()
	if resp6.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on witness violation, got %d", resp6.StatusCode)
	}
	if strings.Contains(string(raw6), "witness") {
		t.Fatalf("internal witness error leaked to HTTP client: %s", string(raw6))
	}
	if !strings.Contains(string(raw6), `"internal server error"`) || !strings.Contains(string(raw6), `"trace_id"`) || !strings.Contains(string(raw6), `"span_id"`) {
		t.Fatalf("expected sanitized error with trace_id and span_id, got: %s", string(raw6))
	}
}

func TestWebBFF_ValidationCacheControlAndStepObserver(t *testing.T) {
	st := newTestStack(t)
	defer st.cleanup()

	// 1. Declarative input validation rejects out-of-range limit and invalid status enum with HTTP 400 + fields.
	reqBad, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, st.webURL+"/api/orders?limit=999&status=BOGUS", nil)
	reqBad.Header.Set("Cookie", "session=alice-session")
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	rawBad, _ := io.ReadAll(respBad.Body)
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid input, got %d: %s", respBad.StatusCode, string(rawBad))
	}
	if !strings.Contains(string(rawBad), `"limit"`) || !strings.Contains(string(rawBad), `"status"`) || !strings.Contains(string(rawBad), `"fields"`) {
		t.Fatalf("expected per-field validation errors for limit and status, got: %s", string(rawBad))
	}

	// 2. Cache-Control header emitted for get_order_page, and StepObserver detects degraded optional shipping step on ord_3.
	reqOrd3, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, st.webURL+"/api/orders/ord_3", nil)
	reqOrd3.Header.Set("Cookie", "session=alice-session")
	respOrd3, err := http.DefaultClient.Do(reqOrd3)
	if err != nil {
		t.Fatal(err)
	}
	rawOrd3, _ := io.ReadAll(respOrd3.Body)
	_ = respOrd3.Body.Close()
	if respOrd3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for ord_3, got %d: %s", respOrd3.StatusCode, string(rawOrd3))
	}
	if cc := respOrd3.Header.Get("Cache-Control"); cc != "private, max-age=10" {
		t.Fatalf("expected Cache-Control 'private, max-age=10', got %q", cc)
	}
	if !strings.Contains(string(rawOrd3), `"shipping_state":"UNKNOWN"`) {
		t.Fatalf("expected optional shipping fallback UNKNOWN for ord_3, got: %s", string(rawOrd3))
	}

	st.stepMu.Lock()
	events := append([]runtime.StepEvent(nil), st.stepEvents...)
	st.stepMu.Unlock()
	foundDegraded := false
	for _, ev := range events {
		if ev.StepID == "shipping" && ev.Optional && ev.Degraded && ev.Err != nil {
			foundDegraded = true
			break
		}
	}
	if !foundDegraded {
		t.Fatalf("expected StepObserver to record degraded optional shipping step, got: %+v", events)
	}
}

func TestMCP_PQCTokenMaxItemsAndStructuredConfirmation(t *testing.T) {
	st := newTestStack(t)
	defer st.cleanup()

	// 0. Unauthenticated tools/call returns HTTP 401 with RFC 9728 WWW-Authenticate header.
	unauthStatus, unauthHdr, unauthBody := callMCPWithResp(t, st.mcpURL, "", `{"jsonrpc":"2.0","id":0,"method":"tools/call","params":{"name":"get_order_overview","arguments":{"order_id":"ord_1"}}}`)
	if unauthStatus != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated MCP call, got %d: %s", unauthStatus, unauthBody)
	}
	if wa := unauthHdr.Get("WWW-Authenticate"); !strings.Contains(wa, `resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"`) {
		t.Fatalf("expected RFC 9728 WWW-Authenticate header, got %q", wa)
	}

	// 0b. Dynamic tools/list filtering: read-only MCP token sees read tools, never sees cancel_order!
	_, _, roList := callMCPWithResp(t, st.mcpURL, "Bearer mcp-readonly-token", `{"jsonrpc":"2.0","id":10,"method":"tools/list"}`)
	if !strings.Contains(roList, `"list_orders"`) || !strings.Contains(roList, `"get_order_overview"`) {
		t.Fatalf("expected read-only tools visible, got: %s", roList)
	}
	if strings.Contains(roList, `"cancel_order"`) {
		t.Fatalf("expected cancel_order hidden from read-only token, got: %s", roList)
	}

	// 1. list_orders caps Alice's 3 orders to max_items=2 to protect LLM context window!
	_, _, listOrdersRes := callMCPWithResp(t, st.mcpURL, "Bearer mcp-alice-token", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_orders","arguments":{"status":""}}}`)
	if strings.Contains(listOrdersRes, "ord_4") || !strings.Contains(listOrdersRes, "ord_1") || !strings.Contains(listOrdersRes, "ord_3") {
		t.Fatalf("expected max_items=2 to cap list to [ord_1, ord_3], got: %s", listOrdersRes)
	}

	// 2. Rotate MCP's ML-DSA-65 signing key live -> next call transparently refreshes remote JWKS!
	if _, err := st.mcpKeys.Rotate(); err != nil {
		t.Fatal(err)
	}
	_, _, res1 := callMCPWithResp(t, st.mcpURL, "Bearer mcp-alice-token", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_order_overview","arguments":{"order_id":"ord_1"}}}`)
	if strings.Contains(res1, "alice@example.com") || strings.Contains(res1, "internal_margin_bps") {
		t.Fatalf("sensitive field leaked in MCP tool output: %s", res1)
	}
	if !strings.Contains(res1, "Alice Tanaka") || !strings.Contains(res1, "IN_TRANSIT") {
		t.Fatalf("missing expected summary data in MCP response after ML-DSA-65 rotation: %s", res1)
	}

	// 3. cancel_order WITHOUT confirmation ticket returns structured recovery hint!
	_, _, res2 := callMCPWithResp(t, st.mcpURL, "Bearer mcp-alice-token", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_1","reason":"test"}}}`)
	if !strings.Contains(res2, `"isError":true`) || !strings.Contains(res2, `"error_code":"confirmation_required"`) || !strings.Contains(res2, `"requires_confirmation":true`) || !strings.Contains(res2, `"trace_id"`) || !strings.Contains(res2, `"span_id"`) {
		t.Fatalf("expected structured confirmation_required hint with trace_id/span_id, got: %s", res2)
	}

	// 4. cancel_order WITH TAMPERED confirmation ticket (signed for ord_1, replayed for ord_2) is rejected!
	ticket, err := auth.MintConfirmationTicket(st.confirmKeys, "user:alice", "cancel_order", json.RawMessage(`{"order_id":"ord_1","reason":"confirmed"}`), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, _, resTampered := callMCPWithResp(t, st.mcpURL, "Bearer mcp-alice-token", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_2","reason":"confirmed"},"_meta":{"confirmation_token":"`+ticket+`"}}}`)
	if !strings.Contains(resTampered, `"isError":true`) || !strings.Contains(resTampered, "arguments tampered") {
		t.Fatalf("expected SignedConfirmationTicket to reject tampered arguments, got: %s", resTampered)
	}

	// 5. cancel_order WITH VALID signed confirmation ticket succeeds!
	_, _, res3 := callMCPWithResp(t, st.mcpURL, "Bearer mcp-alice-token", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_1","reason":"confirmed"},"_meta":{"confirmation_token":"`+ticket+`"}}}`)
	if strings.Contains(res3, `"isError":true`) || !strings.Contains(res3, "CANCELLED") {
		t.Fatalf("expected confirmed cancel_order to succeed, got: %s", res3)
	}

	// 6. Replaying the exact same valid confirmation ticket a second time is rejected by NonceStore!
	_, _, resReplay := callMCPWithResp(t, st.mcpURL, "Bearer mcp-alice-token", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"cancel_order","arguments":{"order_id":"ord_1","reason":"confirmed"},"_meta":{"confirmation_token":"`+ticket+`"}}}`)
	if !strings.Contains(resReplay, `"isError":true`) || !strings.Contains(resReplay, "already used") {
		t.Fatalf("expected NonceStore to reject replayed confirmation ticket, got: %s", resReplay)
	}
}

func TestTokenExchange_SurfacePinningAndScopeCeilingDefenseInDepth(t *testing.T) {
	st := newTestStack(t)
	defer st.cleanup()

	forgedWebExchanger := auth.NewLocalTokenExchanger("mcp-bff", auth.SurfaceWeb, "commerce-core", st.mcpKeys, time.Minute, nil)
	tok, _, err := forgedWebExchanger.Exchange(&auth.EdgeIdentity{Subject: "user:alice", GrantedScopes: []string{"orders:read"}}, auth.ExchangeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.verifier.Verify(tok); !errors.Is(err, auth.ErrSurfaceMismatch) {
		t.Fatalf("expected ErrSurfaceMismatch, got: %v", err)
	}

	forgedScopeExchanger := auth.NewLocalTokenExchanger("mcp-bff", auth.SurfaceMCP, "commerce-core", st.mcpKeys, time.Minute, nil)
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

	webExchanger := auth.NewLocalTokenExchanger("web-bff", auth.SurfaceWeb, "commerce-core", st.webKeys, time.Minute, webbff.ScopeCeiling())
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

func callMCPWithResp(t *testing.T, url, authHdr, payload string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, bytes.NewBufferString(payload))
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
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}
