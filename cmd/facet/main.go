package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/xiangma9712/facet/internal/breaking"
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
		cs := mustCompile(*protoDir, *specPath)
		fmt.Printf("OK: surface %q (%s) validated: %d views, %d operations\n", cs.Spec.Surface, cs.Spec.Transport.Type, len(cs.Views), len(cs.Operations))
		for _, op := range cs.Operations {
			if op.IsCustom {
				fmt.Printf("  - %s: custom handler (auth=%s)\n", op.Spec.Name, op.AuthMode)
			} else {
				fmt.Printf("  - %s: %d execution waves (auth=%s)\n", op.Spec.Name, len(op.Waves), op.AuthMode)
			}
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
		cs := mustCompile(*protoDir, *specPath)
		code, err := codegen.GenerateGo(cs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "codegen error: %v\n", err)
			os.Exit(1)
		}
		writeOutput(*outFile, code)

	case "openapi":
		fs := flag.NewFlagSet("openapi", flag.ExitOnError)
		protoDir := fs.String("proto", "proto", "path to Core protobuf root directory")
		specPath := fs.String("spec", "", "path to HTTP surface YAML spec")
		outFile := fs.String("out", "", "output OpenAPI 3.1 YAML file path")
		_ = fs.Parse(os.Args[2:])
		if *specPath == "" || *outFile == "" {
			fmt.Fprintln(os.Stderr, "error: -spec and -out are required")
			os.Exit(1)
		}
		cs := mustCompile(*protoDir, *specPath)
		doc, err := codegen.GenerateOpenAPI31(cs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "openapi error: %v\n", err)
			os.Exit(1)
		}
		writeOutput(*outFile, doc)

	case "breaking":
		fs := flag.NewFlagSet("breaking", flag.ExitOnError)
		protoDir := fs.String("proto", "proto", "path to Core protobuf root directory")
		againstPath := fs.String("against", "", "path to baseline surface YAML spec")
		specPath := fs.String("spec", "", "path to candidate surface YAML spec")
		_ = fs.Parse(os.Args[2:])
		if *againstPath == "" || *specPath == "" {
			fmt.Fprintln(os.Stderr, "error: -against and -spec are required")
			os.Exit(1)
		}
		files, err := compiler.LoadProtoFiles(context.Background(), *protoDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "proto error: %v\n", err)
			os.Exit(1)
		}
		prevSpec, err := spec.LoadFile(*againstPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "against spec error: %v\n", err)
			os.Exit(1)
		}
		currSpec, err := spec.LoadFile(*specPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "spec error: %v\n", err)
			os.Exit(1)
		}
		prev, err := compiler.CompileWithFiles(files, prevSpec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "against compile error: %v\n", err)
			os.Exit(1)
		}
		curr, err := compiler.CompileWithFiles(files, currSpec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "compile error: %v\n", err)
			os.Exit(1)
		}
		changes := breaking.Check(prev, curr)
		if len(changes) > 0 {
			for _, ch := range changes {
				fmt.Fprintln(os.Stderr, ch.String())
			}
			os.Exit(1)
		}
		fmt.Printf("OK: no breaking changes detected for surface %q\n", curr.Spec.Surface)

	default:
		usage()
		os.Exit(1)
	}
}

func mustCompile(protoDir, specPath string) *compiler.CompiledSurface {
	s, err := spec.LoadFile(specPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "spec error: %v\n", err)
		os.Exit(1)
	}
	cs, err := compiler.Compile(context.Background(), protoDir, s)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compile error: %v\n", err)
		os.Exit(1)
	}
	return cs
}

func writeOutput(outFile string, data []byte) {
	if err := os.MkdirAll(filepath.Dir(outFile), 0o750); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir error: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(outFile, data, 0o644); err != nil { //nolint:gosec // G306: generated Go/OpenAPI source files should be readable
		fmt.Fprintf(os.Stderr, "write error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Generated %s (%d bytes)\n", outFile, len(data))
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  facet validate -proto proto -spec path/to/surface.yaml")
	fmt.Fprintln(os.Stderr, "  facet gen      -proto proto -spec path/to/surface.yaml -out path/to/bff_gen.go")
	fmt.Fprintln(os.Stderr, "  facet openapi  -proto proto -spec path/to/surface.yaml -out path/to/openapi.yaml")
	fmt.Fprintln(os.Stderr, "  facet breaking -proto proto -against old.yaml -spec new.yaml")
}
