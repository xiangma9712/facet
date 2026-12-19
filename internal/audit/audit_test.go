package audit_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/xiangma9712/facet/internal/audit"
	"github.com/xiangma9712/facet/internal/compiler"
	"github.com/xiangma9712/facet/internal/spec"
)

func TestAnalyzeCommerceCleanAndStrict(t *testing.T) {
	root := filepath.Join("..", "..")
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
	if len(rep.FieldExposures) == 0 {
		t.Fatalf("expected field exposures tracked")
	}
	md := rep.FormatMarkdown()
	if !strings.Contains(md, "examples.commerce.v1.Customer.email") || !strings.Contains(md, "| `PII` |") {
		t.Fatalf("expected Markdown lineage to include guarded Customer.email PII, got:\n%s", md)
	}
	if _, err := rep.FormatJSON(); err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
}

func TestAnalyzeDetectsWarnings(t *testing.T) {
	root := filepath.Join("..", "..")
	files, err := compiler.LoadProtoSource(t.Context(), filepath.Join(root, "proto"))
	if err != nil {
		t.Fatalf("LoadProtoSource: %v", err)
	}

	// MCP list without max_items + unguarded PII on web surface -> warnings!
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
