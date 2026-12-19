package compiler_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xiangma9712/facet/cmd/facet/internal/compiler"
	"github.com/xiangma9712/facet/cmd/facet/internal/spec"
)

func protoRoot(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "..", "..", "..", "proto")
}

func TestCompileValidSurfaces(t *testing.T) {
	ctx := context.Background()
	files, err := compiler.LoadProtoFiles(ctx, protoRoot(t))
	if err != nil {
		t.Fatalf("LoadProtoFiles: %v", err)
	}

	webSpec, err := spec.LoadFile(filepath.Join("..", "..", "..", "..", "examples", "commerce", "surfaces", "web.surface.yaml"))
	if err != nil {
		t.Fatalf("LoadFile web: %v", err)
	}
	webCompiled, err := compiler.CompileWithFiles(files, webSpec)
	if err != nil {
		t.Fatalf("Compile web: %v", err)
	}
	if len(webCompiled.Operations) != 6 {
		t.Fatalf("expected 6 operations, got %d", len(webCompiled.Operations))
	}
	if !webCompiled.HasCustom {
		t.Fatalf("expected web surface to report HasCustom == true")
	}
	// list_orders (index 0) should project repeated OrderSummary view.
	if !webCompiled.Operations[0].Output[1].IsViewList {
		t.Fatalf("expected list_orders output 'orders' to be IsViewList == true")
	}
	// get_order_page (index 1) should partition into 2 parallel waves:
	// Wave 0: [order, shipping], Wave 1: [customer, caps]
	waves := webCompiled.Operations[1].Waves
	if len(waves) != 2 {
		t.Fatalf("expected 2 DAG waves, got %d", len(waves))
	}
	if len(waves[0]) != 2 || len(waves[1]) != 2 {
		t.Fatalf("expected wave sizes [2, 2], got [%d, %d]", len(waves[0]), len(waves[1]))
	}

	mcpSpec, err := spec.LoadFile(filepath.Join("..", "..", "..", "..", "examples", "commerce", "surfaces", "mcp.surface.yaml"))
	if err != nil {
		t.Fatalf("LoadFile mcp: %v", err)
	}
	if _, err := compiler.CompileWithFiles(files, mcpSpec); err != nil {
		t.Fatalf("Compile mcp: %v", err)
	}
}

func TestCompileErrors(t *testing.T) {
	ctx := context.Background()
	files, err := compiler.LoadProtoFiles(ctx, protoRoot(t))
	if err != nil {
		t.Fatalf("LoadProtoFiles: %v", err)
	}

	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "cel field typo caught at compile time",
			yaml: `
version: v1
surface: web
transport: { type: http }
auth: { scope_ceiling: ["orders:read", "customers:read"] }
operations:
  - name: get_order
    http: { method: GET, path: "/orders/{id}" }
    input: { id: string }
    steps:
      - id: order
        call: examples.commerce.v1.OrderService/GetOrder
        with: { id: "input.id" }
      - id: cust
        call: examples.commerce.v1.CustomerService/GetCustomer
        with: { id: "steps.order.order.custmer_id" }
    output:
      name: "steps.cust.customer.display_name"
`,
			wantErr: "undefined field 'custmer_id'",
		},
		{
			name: "cel type mismatch caught at compile time",
			yaml: `
version: v1
surface: web
transport: { type: http }
auth: { scope_ceiling: ["orders:read"] }
operations:
  - name: get_order
    http: { method: GET, path: "/orders/{id}" }
    input: { id: int64 }
    steps:
      - id: order
        call: examples.commerce.v1.OrderService/GetOrder
        with: { id: "input.id" }
    output:
      status: "steps.order.order.status"
`,
			wantErr: "cel type mismatch",
		},
		{
			name: "cyclic step dependency caught at compile time",
			yaml: `
version: v1
surface: web
transport: { type: http }
auth: { scope_ceiling: ["orders:read", "customers:read"] }
operations:
  - name: cyclic
    http: { method: GET, path: "/cyclic" }
    input: { id: string }
    steps:
      - id: a
        call: examples.commerce.v1.OrderService/GetOrder
        with: { id: "steps.b.customer.id" }
      - id: b
        call: examples.commerce.v1.CustomerService/GetCustomer
        with: { id: "steps.a.order.customer_id" }
    output:
      status: "steps.a.order.status"
`,
			wantErr: "cyclic dependency",
		},
		{
			name: "scope ceiling violation caught at compile time",
			yaml: `
version: v1
surface: external
transport: { type: http }
auth: { scope_ceiling: ["orders:read"] }
operations:
  - name: delete_order
    http: { method: DELETE, path: "/orders/{id}" }
    input: { id: string }
    steps:
      - id: del
        call: examples.commerce.v1.OrderService/DeleteOrderPermanently
        with: { id: "input.id" }
    output:
      deleted: "steps.del.deleted"
`,
			wantErr: "scope ceiling violation",
		},
		{
			name: "mcp calling AI_AGENT_POLICY_DENY rpc caught at compile time",
			yaml: `
version: v1
surface: mcp
transport: { type: mcp }
auth: { scope_ceiling: ["orders:admin_delete"] }
operations:
  - name: delete_order
    mcp: { destructive: true, require_confirmation: true }
    input: { id: string }
    steps:
      - id: del
        call: examples.commerce.v1.OrderService/DeleteOrderPermanently
        with: { id: "input.id" }
    output:
      deleted: "steps.del.deleted"
`,
			wantErr: "AI_AGENT_POLICY_DENY",
		},
		{
			name: "mcp calling REQUIRE_CONFIRMATION rpc without require_confirmation flag",
			yaml: `
version: v1
surface: mcp
transport: { type: mcp }
auth: { scope_ceiling: ["orders:cancel"] }
operations:
  - name: cancel_order
    mcp: { destructive: true, require_confirmation: false }
    input: { id: string, reason: string }
    steps:
      - id: res
        call: examples.commerce.v1.OrderService/CancelOrder
        with: { id: "input.id", reason: "input.reason" }
    output:
      status: "steps.res.order.status"
`,
			wantErr: "require_confirmation: true",
		},
		{
			name: "public surface operation cannot call authenticated core rpc",
			yaml: `
version: v1
surface: web
transport: { type: http }
auth: { scope_ceiling: ["orders:read"] }
operations:
  - name: public_order
    auth: public
    http: { method: GET, path: "/public/orders/{id}" }
    input: { id: string }
    steps:
      - id: order
        call: examples.commerce.v1.OrderService/GetOrder
        with: { id: "input.id" }
    output:
      status: "steps.order.order.status"
`,
			wantErr: "public auth violation",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := spec.Parse([]byte(tc.yaml))
			if err != nil {
				t.Fatalf("spec.Parse unexpected error: %v", err)
			}
			_, err = compiler.CompileWithFiles(files, s)
			if err == nil {
				t.Fatalf("expected compile error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestFieldSensitivityEnforcement(t *testing.T) {
	files, err := compiler.LoadProtoFiles(t.Context(), protoRoot(t))
	if err != nil {
		t.Fatalf("LoadProtoFiles: %v", err)
	}

	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "SECRET field rejected in view on any surface",
			yaml: `
version: v1
surface: web
transport: { type: http }
auth: { scope_ceiling: ["customers:read"] }
views:
  CustomerLeak:
    source: examples.commerce.v1.Customer
    pick:
      ssn: ssn_last4
operations:
  - name: ping
    http: { method: GET, path: "/ping" }
    auth: public
    handler: custom
    input: {}
    output: { ok: bool }
`,
			wantErr: "SECRET field examples.commerce.v1.Customer.ssn_last4",
		},
		{
			name: "INTERNAL field rejected on web surface",
			yaml: `
version: v1
surface: web
transport: { type: http }
auth: { scope_ceiling: ["orders:read"] }
views:
  OrderLeak:
    source: examples.commerce.v1.Order
    pick:
      margin: internal_margin_bps
operations:
  - name: ping
    http: { method: GET, path: "/ping" }
    auth: public
    handler: custom
    input: {}
    output: { ok: bool }
`,
			wantErr: "INTERNAL field examples.commerce.v1.Order.internal_margin_bps",
		},
		{
			name: "INTERNAL field rejected in CEL output on mcp surface",
			yaml: `
version: v1
surface: mcp
transport: { type: mcp }
auth: { scope_ceiling: ["orders:read"] }
operations:
  - name: leak_margin
    mcp: { read_only: true }
    input: { id: string }
    steps:
      - id: order
        call: examples.commerce.v1.OrderService/GetOrder
        with: { id: "input.id" }
    output:
      margin: "steps.order.order.internal_margin_bps"
`,
			wantErr: "INTERNAL field examples.commerce.v1.Order.internal_margin_bps",
		},
		{
			name: "PII field rejected on mcp without when guard",
			yaml: `
version: v1
surface: mcp
transport: { type: mcp }
auth: { scope_ceiling: ["customers:read"] }
operations:
  - name: get_customer
    mcp: { read_only: true }
    input: { id: string }
    steps:
      - id: cust
        call: examples.commerce.v1.CustomerService/GetCustomer
        with: { id: "input.id" }
    output:
      email: "steps.cust.customer.email"
`,
			wantErr: "PII field examples.commerce.v1.Customer.email",
		},
		{
			name: "PII field allowed on web when guarded with when clause",
			yaml: `
version: v1
surface: web
transport: { type: http }
auth: { scope_ceiling: ["customers:read", "pii:read"] }
operations:
  - name: get_customer
    http: { method: GET, path: "/customers/{id}" }
    input: { id: string }
    steps:
      - id: cust
        call: examples.commerce.v1.CustomerService/GetCustomer
        with: { id: "input.id" }
    output:
      email:
        expr: "steps.cust.customer.email"
        when: "auth.has_scope('pii:read')"
`,
			wantErr: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := spec.Parse([]byte(tc.yaml))
			if err != nil {
				t.Fatalf("spec.Parse unexpected error: %v", err)
			}
			_, err = compiler.CompileWithFiles(files, s)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected compile success, got: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}
