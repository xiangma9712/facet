package codegen_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/xiangma9712/facet/internal/codegen"
	"github.com/xiangma9712/facet/internal/compiler"
	"github.com/xiangma9712/facet/internal/spec"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
)

func TestGoldenGeneratedFiles(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join("..", "..")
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
		if c.kind == "go" {
			got, err = codegen.GenerateGo(cs)
		} else {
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
	root := filepath.Join("..", "..")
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
