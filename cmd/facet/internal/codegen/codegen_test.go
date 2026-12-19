package codegen_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xiangma9712/facet/cmd/facet/internal/codegen"
	"github.com/xiangma9712/facet/cmd/facet/internal/compiler"
	"github.com/xiangma9712/facet/cmd/facet/internal/spec"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
)

func TestGoldenGeneratedFiles(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join("..", "..", "..", "..")
	protoDir := filepath.Join(root, "proto")

	files, err := compiler.LoadProtoSource(ctx, protoDir)
	if err != nil {
		t.Fatalf("LoadProtoSource: %v", err)
	}

	checks := []struct {
		specPath string
		outPath  string
		kind     string
	}{
		{
			specPath: filepath.Join(root, "examples", "commerce", "surfaces", "web.surface.yaml"),
			outPath:  filepath.Join(root, "examples", "commerce", "gen", "webbff", "bff_gen.go"),
			kind:     "go",
		},
		{
			specPath: filepath.Join(root, "examples", "commerce", "surfaces", "mcp.surface.yaml"),
			outPath:  filepath.Join(root, "examples", "commerce", "gen", "mcpbff", "bff_gen.go"),
			kind:     "go",
		},
		{
			specPath: filepath.Join(root, "examples", "commerce", "surfaces", "web.surface.yaml"),
			outPath:  filepath.Join(root, "examples", "commerce", "gen", "webbff", "openapi.yaml"),
			kind:     "openapi",
		},
		{
			specPath: filepath.Join(root, "examples", "commerce", "surfaces", "web.surface.yaml"),
			outPath:  filepath.Join(root, "examples", "quickstart", "gen", "webbff", "bff_gen.go"),
			kind:     "go-minimal",
		},
	}

	for _, c := range checks {
		s, err := spec.LoadFile(c.specPath)
		if err != nil {
			t.Fatalf("spec.LoadFile(%s): %v", c.specPath, err)
		}
		cs, err := compiler.CompileWithFiles(files, s)
		if err != nil {
			t.Fatalf("CompileWithFiles(%s): %v", c.specPath, err)
		}

		var got []byte
		switch c.kind {
		case "go":
			got, err = codegen.GenerateGo(cs)
		case "go-minimal":
			got, err = codegen.GenerateGoWithOptions(cs, codegen.GoGenOptions{Client: codegen.ClientMinimal})
		default:
			got, err = codegen.GenerateOpenAPI31(cs)
		}
		if err != nil {
			t.Fatalf("generate(%s, %s): %v", c.kind, c.specPath, err)
		}

		want, err := os.ReadFile(c.outPath)
		if err != nil {
			t.Fatalf("read golden %s: %v", c.outPath, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("golden mismatch for %s (run `make gen openapi` to regenerate)", c.outPath)
		}
	}
}

func TestLoadProtoSourceFromBinpb(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join("..", "..", "..", "..")
	files, err := compiler.LoadProtoFiles(ctx, filepath.Join(root, "proto"))
	if err != nil {
		t.Fatalf("LoadProtoFiles: %v", err)
	}

	var fds descriptorpb.FileDescriptorSet
	files.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		fds.File = append(fds.File, protodesc.ToFileDescriptorProto(fd))
		return true
	})
	raw, err := proto.Marshal(&fds)
	if err != nil {
		t.Fatalf("marshal FileDescriptorSet: %v", err)
	}
	binpbPath := filepath.Join(t.TempDir(), "core.binpb")
	if err := os.WriteFile(binpbPath, raw, 0o600); err != nil {
		t.Fatalf("write binpb: %v", err)
	}

	s, err := spec.LoadFile(filepath.Join(root, "examples", "commerce", "surfaces", "web.surface.yaml"))
	if err != nil {
		t.Fatalf("spec.LoadFile: %v", err)
	}
	cs, err := compiler.Compile(ctx, binpbPath, s)
	if err != nil {
		t.Fatalf("Compile from .binpb: %v", err)
	}
	if len(cs.Operations) != 6 {
		t.Fatalf("expected 6 operations compiled from .binpb, got %d", len(cs.Operations))
	}
}

func TestGenerateGoMinimalZeroFacetRuntimeDeps(t *testing.T) {
	ctx := t.Context()
	root, err := filepath.Abs(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		t.Fatalf("abs root: %v", err)
	}
	files, err := compiler.LoadProtoSource(ctx, filepath.Join(root, "proto"))
	if err != nil {
		t.Fatalf("LoadProtoSource: %v", err)
	}

	tmpMod := t.TempDir()
	goMod := "module example.com/minimalcheck\n\ngo 1.27.5\n\nrequire (\n\tgithub.com/xiangma9712/facet v0.0.0\n\tgolang.org/x/sync v0.25.0\n)\n\nreplace github.com/xiangma9712/facet => " + root + "\n"
	if err := os.WriteFile(filepath.Join(tmpMod, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	// Copy parent and examples go.sum so offline builds resolve transitive dependencies cleanly.
	var combinedSum []byte
	for _, sumPath := range []string{filepath.Join(root, "go.sum"), filepath.Join(root, "examples", "go.sum")} {
		if sumBytes, err := os.ReadFile(sumPath); err == nil { //nolint:gosec // G304: test reads repo's own go.sum
			combinedSum = append(combinedSum, sumBytes...)
			combinedSum = append(combinedSum, '\n')
		}
	}
	if len(combinedSum) > 0 {
		if err := os.WriteFile(filepath.Join(tmpMod, "go.sum"), combinedSum, 0o600); err != nil { //nolint:gosec // G703: writes fixed filename into t.TempDir()
			t.Fatalf("write go.sum: %v", err)
		}
	}

	specs := []struct {
		specFile string
		pkgName  string
	}{
		{"web.surface.yaml", "webbff"},
		{"mcp.surface.yaml", "mcpbff"},
	}
	for _, tc := range specs {
		s, err := spec.LoadFile(filepath.Join(root, "examples", "commerce", "surfaces", tc.specFile))
		if err != nil {
			t.Fatalf("spec.LoadFile(%s): %v", tc.specFile, err)
		}
		cs, err := compiler.CompileWithFiles(files, s)
		if err != nil {
			t.Fatalf("CompileWithFiles(%s): %v", tc.specFile, err)
		}
		code, err := codegen.GenerateGoWithOptions(cs, codegen.GoGenOptions{Client: codegen.ClientMinimal})
		if err != nil {
			t.Fatalf("GenerateGoWithOptions(%s): %v", tc.specFile, err)
		}
		src := string(code)
		if strings.Contains(src, "github.com/xiangma9712/facet/pkg/") {
			t.Fatalf("minimal output for %s must not import facet/pkg/*:\n%s", tc.specFile, src)
		}
		if strings.Contains(src, "connectrpc.com/connect") {
			t.Fatalf("minimal output for %s must not import connectrpc.com/connect:\n%s", tc.specFile, src)
		}
		if tc.pkgName == "mcpbff" && !strings.Contains(src, "func (b *BFF) Tools() []MCPToolDef") {
			t.Fatalf("minimal mcp output missing Tools() []MCPToolDef")
		}
		pkgDir := filepath.Join(tmpMod, tc.pkgName)
		if err := os.MkdirAll(pkgDir, 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", pkgDir, err)
		}
		if err := os.WriteFile(filepath.Join(pkgDir, "bff_gen.go"), code, 0o600); err != nil {
			t.Fatalf("write %s/bff_gen.go: %v", tc.pkgName, err)
		}
	}

	cmd := exec.CommandContext(ctx, "go", "build", "-mod=mod", "./...")
	cmd.Dir = tmpMod
	cmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("minimal generated packages failed to compile: %v\n%s", err, string(out))
	}
}
