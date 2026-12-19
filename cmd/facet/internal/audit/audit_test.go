package audit_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/xiangma9712/facet/cmd/facet/internal/audit"
	"github.com/xiangma9712/facet/cmd/facet/internal/compiler"
	"github.com/xiangma9712/facet/cmd/facet/internal/spec"
)

func TestAnalyzeCommerceLeafLineageAndCleanStrict(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	files, err := compiler.LoadProtoSource(t.Context(), filepath.Join(root, "proto"))
	if err != nil {
		t.Fatalf("LoadProtoSource: %v", err)
	}
	webSpec, err := spec.LoadFile(filepath.Join(root, "examples", "commerce", "surfaces", "web.surface.yaml"))
	if err != nil {
		t.Fatalf("LoadFile web: %v", err)
	}
	mcpSpec, err := spec.LoadFile(filepath.Join(root, "examples", "commerce", "surfaces", "mcp.surface.yaml"))
	if err != nil {
		t.Fatalf("LoadFile mcp: %v", err)
	}
	webCS, err := compiler.CompileWithFiles(files, webSpec)
	if err != nil {
		t.Fatalf("Compile web: %v", err)
	}
	mcpCS, err := compiler.CompileWithFiles(files, mcpSpec)
	if err != nil {
		t.Fatalf("Compile mcp: %v", err)
	}

	rep := audit.Analyze(files, []*compiler.CompiledSurface{webCS, mcpCS})
	if rep.HasErrors() || rep.HasWarnings() {
		t.Fatalf("expected clean commerce audit report, got:\n%s", rep.FormatText())
	}
	if len(rep.RPCCoverage) != 6 {
		t.Fatalf("expected 6 Core RPCs tracked, got %d", len(rep.RPCCoverage))
	}
	for _, fe := range rep.FieldExposures {
		if fe.Field == "examples.commerce.v1.GetCustomerResponse.customer" || fe.Field == "examples.commerce.v1.Order.total_amount" {
			t.Fatalf("intermediate wrapper field should be excluded from leaf lineage: %+v", fe)
		}
	}
	md := rep.FormatMarkdown()
	if !strings.Contains(md, "examples.commerce.v1.Customer.email") || !strings.Contains(md, "| `PII` |") {
		t.Fatalf("expected Markdown lineage to include guarded Customer.email PII, got:\n%s", md)
	}
	if !strings.Contains(md, "examples.commerce.v1.Money.cents") {
		t.Fatalf("expected Markdown lineage to include leaf Money.cents, got:\n%s", md)
	}
	if _, err := rep.FormatJSON(); err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
}

func TestAnalyzeExcludePackages(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	files, err := compiler.LoadProtoSource(t.Context(), filepath.Join(root, "proto"))
	if err != nil {
		t.Fatalf("LoadProtoSource: %v", err)
	}
	rep := audit.AnalyzeWithOptions(files, nil, audit.Options{
		ExcludePackages: []string{"examples.commerce."},
	})
	if len(rep.RPCCoverage) != 0 {
		t.Fatalf("expected excluded package RPCs to be skipped, got %d entries", len(rep.RPCCoverage))
	}
}

func TestAuditDiffDetectsAddedRemovedGuardRemovedAndNewPII(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	files, err := compiler.LoadProtoSource(t.Context(), filepath.Join(root, "proto"))
	if err != nil {
		t.Fatalf("LoadProtoSource: %v", err)
	}

	baseYAML := `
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
      display_name: "steps.cust.customer.display_name"
      email:
        expr: "steps.cust.customer.email"
        when: "auth.has_scope('pii:read')"
`
	currYAML := `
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
      id: "steps.cust.customer.id"
      email: "steps.cust.customer.email"
`
	baseSpec, err := spec.Parse([]byte(baseYAML))
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	currSpec, err := spec.Parse([]byte(currYAML))
	if err != nil {
		t.Fatalf("parse curr: %v", err)
	}
	baseCS, err := compiler.CompileWithFiles(files, baseSpec)
	if err != nil {
		t.Fatalf("compile base: %v", err)
	}
	currCS, err := compiler.CompileWithFiles(files, currSpec)
	if err != nil {
		t.Fatalf("compile curr: %v", err)
	}

	baseRep := audit.Analyze(files, []*compiler.CompiledSurface{baseCS})
	currRep := audit.Analyze(files, []*compiler.CompiledSurface{currCS})
	diff := audit.Diff(baseRep, currRep)
	currRep.Diff = diff

	if len(diff.Added) != 1 || diff.Added[0].Field != "examples.commerce.v1.Customer.id" {
		t.Fatalf("unexpected Added diff: %+v", diff.Added)
	}
	if len(diff.Removed) != 1 || diff.Removed[0].Field != "examples.commerce.v1.Customer.display_name" {
		t.Fatalf("unexpected Removed diff: %+v", diff.Removed)
	}
	if len(diff.GuardRemoved) != 1 || diff.GuardRemoved[0].Field != "examples.commerce.v1.Customer.email" {
		t.Fatalf("unexpected GuardRemoved diff: %+v", diff.GuardRemoved)
	}
	if len(diff.NewPII) != 1 || diff.NewPII[0].Field != "examples.commerce.v1.Customer.email" {
		t.Fatalf("unexpected NewPII diff: %+v", diff.NewPII)
	}
	md := currRep.FormatMarkdown()
	if !strings.Contains(md, "### Exposure Diff vs Baseline") || !strings.Contains(md, "Guard Removed") {
		t.Fatalf("expected Markdown diff section, got:\n%s", md)
	}
}

func TestAnalyzeDetectsWarnings(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	files, err := compiler.LoadProtoSource(t.Context(), filepath.Join(root, "proto"))
	if err != nil {
		t.Fatalf("LoadProtoSource: %v", err)
	}

	yaml := `
version: v1
surface: mcp
transport: { type: mcp }
auth: { scope_ceiling: ["orders:read"] }
views:
  OrderTiny:
    source: examples.commerce.v1.Order
    pick:
      id: id
operations:
  - name: list_unbounded
    mcp: { read_only: true }
    input: { status: string }
    steps:
      - id: list
        call: examples.commerce.v1.OrderService/ListOrders
        with: { status: "input.status" }
    output:
      orders:
        view: OrderTiny
        from: "steps.list.orders"
`
	s, err := spec.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("spec.Parse: %v", err)
	}
	cs, err := compiler.CompileWithFiles(files, s)
	if err != nil {
		t.Fatalf("CompileWithFiles: %v", err)
	}

	rep := audit.Analyze(files, []*compiler.CompiledSurface{cs})
	if !rep.HasWarnings() {
		t.Fatalf("expected warning for unbounded MCP list, got:\n%s", rep.FormatText())
	}
	found := false
	for _, f := range rep.Findings {
		if f.Code == "mcp_unbounded_list" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected mcp_unbounded_list finding, got: %+v", rep.Findings)
	}
}
