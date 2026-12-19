package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestQuickstartMinimalBFF(t *testing.T) {
	srv := httptest.NewServer(newServer())
	defer srv.Close()

	doGet := func(path, user, scopes string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if user != "" {
			req.Header.Set("X-User", user)
		}
		if scopes != "" {
			req.Header.Set("X-Scopes", scopes)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// 1. Missing X-User header -> 401 via custom Authenticator.
	if status, body := doGet("/api/orders/ord_1", "", ""); status != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", status, body)
	}

	// 2. Without pii:read -> 200 with customer_email redacted and no internal/secret leaks.
	status, body := doGet("/api/orders/ord_1", "user:alice", "orders:read,customers:read,shipping:read")
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", status, body)
	}
	if strings.Contains(body, "alice@example.com") || strings.Contains(body, "internal_margin_bps") || strings.Contains(body, "1234") {
		t.Fatalf("sensitive field leaked: %s", body)
	}

	// 3. With pii:read -> 200 with customer_email included.
	status, body = doGet("/api/orders/ord_1", "user:alice", "orders:read,customers:read,shipping:read,pii:read")
	if status != http.StatusOK || !strings.Contains(body, `"customer_email":"alice@example.com"`) {
		t.Fatalf("expected email with pii:read, got %d: %s", status, body)
	}

	// 4. Not found -> 404 via custom BFF.ErrorWriter.
	if status, body := doGet("/api/orders/missing", "user:alice", "orders:read"); status != http.StatusNotFound || !strings.Contains(body, `"not_found"`) {
		t.Fatalf("expected 404 not_found, got %d: %s", status, body)
	}

	// 5. Cross-user access -> 403 via custom BFF.ErrorWriter.
	if status, body := doGet("/api/orders/ord_2", "user:alice", "orders:read"); status != http.StatusForbidden || !strings.Contains(body, `"permission_denied"`) {
		t.Fatalf("expected 403 permission_denied, got %d: %s", status, body)
	}

	// 6. Out-of-range query param -> 400 via generated Input.Validate().
	if status, body := doGet("/api/orders?limit=999", "user:alice", "orders:read"); status != http.StatusBadRequest || !strings.Contains(body, `"limit"`) {
		t.Fatalf("expected 400 validation error for limit, got %d: %s", status, body)
	}
}
