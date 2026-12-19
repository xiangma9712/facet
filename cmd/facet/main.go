package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/xiangma9712/facet/internal/codegen"
	"github.com/xiangma9712/facet/internal/compiler"
	"github.com/xiangma9712/facet/internal/spec"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "validate":
		fs := flag.NewFlagSet("validate", flag.ExitOnError)
		protoDir := fs.String("proto", "proto", "path to Core protobuf root directory")
		specPath := fs.String("spec", "", "path to surface YAML spec")
		_ = fs.Parse(os.Args[2:])
		if *specPath == "" {
			fmt.Fprintln(os.Stderr, "error: -spec is required")
			os.Exit(1)
		}
		s, err := spec.LoadFile(*specPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "spec error: %v\n", err)
			os.Exit(1)
		}
		cs, err := compiler.Compile(context.Background(), *protoDir, s)
		if err != nil {
			fmt.Fprintf(os.Stderr, "compile error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("OK: surface %q (%s) validated: %d views, %d operations\n", cs.Spec.Surface, cs.Spec.Transport.Type, len(cs.Views), len(cs.Operations))
		for _, op := range cs.Operations {
			fmt.Printf("  - %s: %d execution waves\n", op.Spec.Name, len(op.Waves))
		}

	case "gen":
		fs := flag.NewFlagSet("gen", flag.ExitOnError)
		protoDir := fs.String("proto", "proto", "path to Core protobuf root directory")
		specPath := fs.String("spec", "", "path to surface YAML spec")
		outFile := fs.String("out", "", "output Go file path")
		_ = fs.Parse(os.Args[2:])
		if *specPath == "" || *outFile == "" {
			fmt.Fprintln(os.Stderr, "error: -spec and -out are required")
			os.Exit(1)
		}
		s, err := spec.LoadFile(*specPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "spec error: %v\n", err)
			os.Exit(1)
		}
		cs, err := compiler.Compile(context.Background(), *protoDir, s)
		if err != nil {
			fmt.Fprintf(os.Stderr, "compile error: %v\n", err)
			os.Exit(1)
		}
		code, err := codegen.GenerateGo(cs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "codegen error: %v\n", err)
			os.Exit(1)
		}
		if err := os.MkdirAll(filepath.Dir(*outFile), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir error: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*outFile, code, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Generated %s (%d bytes)\n", *outFile, len(code))

	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  facet validate -proto proto -spec path/to/surface.yaml")
	fmt.Fprintln(os.Stderr, "  facet gen      -proto proto -spec path/to/surface.yaml -out path/to/bff_gen.go")
}
