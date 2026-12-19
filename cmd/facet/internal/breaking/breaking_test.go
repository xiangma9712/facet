package breaking_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/xiangma9712/facet/cmd/facet/internal/breaking"
	"github.com/xiangma9712/facet/cmd/facet/internal/compiler"
	"github.com/xiangma9712/facet/cmd/facet/internal/spec"
)

func TestBreakingChanges(t *testing.T) {
	files, err := compiler.LoadProtoFiles(context.Background(), filepath.Join("..", "..", "..", "..", "proto"))
	if err != nil {
		t.Fatal(err)
	}

	baseYAML := `
version: v1
surface: external
transport: { type: http }
auth: { scope_ceiling: ["orders:read"] }
views:
  OrderV1:
    source: examples.commerce.v1.Order
    pick:
      id: id
      status: status
operations:
  - name: get_order
    http: { method: GET, path: "/v1/orders/{id}" }
    input: { id: string }
    steps:
      - id: order
        call: examples.commerce.v1.OrderService/GetOrder
        with: { id: "input.id" }
    output:
      order: { view: OrderV1, from: "steps.order.order" }
`
	prevSpec, err := spec.Parse([]byte(baseYAML))
	if err != nil {
		t.Fatal(err)
	}
	prev, err := compiler.CompileWithFiles(files, prevSpec)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Additive change (adding a new field to view + adding a new output field) -> 0 breaking changes.
	additiveYAML := `
version: v1
surface: external
transport: { type: http }
auth: { scope_ceiling: ["orders:read"] }
views:
  OrderV1:
    source: examples.commerce.v1.Order
    pick:
      id: id
      status: status
      currency: total_amount.currency
operations:
  - name: get_order
    http: { method: GET, path: "/v1/orders/{id}" }
    input: { id: string }
    steps:
      - id: order
        call: examples.commerce.v1.OrderService/GetOrder
        with: { id: "input.id" }
    output:
      order: { view: OrderV1, from: "steps.order.order" }
      tenant: "steps.order.order.tenant_id"
`
	addSpec, _ := spec.Parse([]byte(additiveYAML))
	addComp, err := compiler.CompileWithFiles(files, addSpec)
	if err != nil {
		t.Fatal(err)
	}
	if ch := breaking.Check(prev, addComp); len(ch) != 0 {
		t.Fatalf("expected 0 breaking changes for additive update, got: %v", ch)
	}

	// 2. Breaking changes (remove view field + change HTTP path + add required input).
	breakingYAML := `
version: v1
surface: external
transport: { type: http }
auth: { scope_ceiling: ["orders:read"] }
views:
  OrderV1:
    source: examples.commerce.v1.Order
    pick:
      id: id
operations:
  - name: get_order
    http: { method: GET, path: "/v2/orders/{id}" }
    input: { id: string, region: string }
    steps:
      - id: order
        call: examples.commerce.v1.OrderService/GetOrder
        with: { id: "input.id" }
    output:
      order: { view: OrderV1, from: "steps.order.order" }
`
	brkSpec, _ := spec.Parse([]byte(breakingYAML))
	brkComp, err := compiler.CompileWithFiles(files, brkSpec)
	if err != nil {
		t.Fatal(err)
	}
	ch := breaking.Check(prev, brkComp)
	if len(ch) != 3 {
		t.Fatalf("expected 3 breaking changes (VIEW_FIELD_REMOVED, HTTP_ROUTE_CHANGED, INPUT_FIELD_ADDED), got %d: %v", len(ch), ch)
	}
}
