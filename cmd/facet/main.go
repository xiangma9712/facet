package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xiangma9712/facet/cmd/facet/internal/audit"
	"github.com/xiangma9712/facet/cmd/facet/internal/breaking"
	"github.com/xiangma9712/facet/cmd/facet/internal/codegen"
	"github.com/xiangma9712/facet/cmd/facet/internal/compiler"
	"github.com/xiangma9712/facet/cmd/facet/internal/spec"
	"google.golang.org/protobuf/reflect/protoregistry"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "validate":
		fs := flag.NewFlagSet("validate", flag.ExitOnError)
		protoDir := fs.String("proto", "proto", "path to Core protobuf root directory or .binpb FileDescriptorSet")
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
		protoDir := fs.String("proto", "proto", "path to Core protobuf root directory or .binpb FileDescriptorSet")
		specPath := fs.String("spec", "", "path to surface YAML spec")
		outFile := fs.String("out", "", "output Go file path")
		clientTarget := fs.String("client", string(codegen.ClientConnect), "client/runtime target: connect (default) or minimal (zero facet/pkg/* deps)")
		_ = fs.Parse(os.Args[2:])
		if *specPath == "" || *outFile == "" {
			fmt.Fprintln(os.Stderr, "error: -spec and -out are required")
			os.Exit(1)
		}
		cs := mustCompile(*protoDir, *specPath)
		code, err := codegen.GenerateGoWithOptions(cs, codegen.GoGenOptions{
			Client: codegen.ClientTarget(*clientTarget),
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "codegen error: %v\n", err)
			os.Exit(1)
		}
		writeOutput(*outFile, code)

	case "openapi":
		fs := flag.NewFlagSet("openapi", flag.ExitOnError)
		protoDir := fs.String("proto", "proto", "path to Core protobuf root directory or .binpb FileDescriptorSet")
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

	case "audit":
		fs := flag.NewFlagSet("audit", flag.ExitOnError)
		protoSrc := fs.String("proto", "proto", "path to Core protobuf root directory or .binpb FileDescriptorSet")
		var specPaths stringSliceFlag
		fs.Var(&specPaths, "spec", "path to surface YAML spec (repeatable)")
		var excludePkgs stringSliceFlag
		fs.Var(&excludePkgs, "exclude-pkg", "protobuf package prefix to exclude from coverage/sensitivity checks (repeatable)")
		var againstPaths stringSliceFlag
		fs.Var(&againstPaths, "against", "baseline surface YAML spec for PR Exposure Diff (repeatable)")
		againstProto := fs.String("against-proto", "", "optional baseline proto directory or .binpb (defaults to -proto)")
		format := fs.String("format", "text", "output format: text, markdown, or json")
		strict := fs.Bool("strict", false, "exit non-zero on warnings and guard-removed regressions as well as errors")
		_ = fs.Parse(os.Args[2:])

		files, err := compiler.LoadProtoSource(context.Background(), *protoSrc)
		if err != nil {
			fmt.Fprintf(os.Stderr, "proto error: %v\n", err)
			os.Exit(1)
		}
		surfaces := compileSurfacesOrExit(files, specPaths, "")
		opts := audit.Options{ExcludePackages: excludePkgs}
		rep := audit.AnalyzeWithOptions(files, surfaces, opts)

		if len(againstPaths) > 0 {
			baseFiles := files
			if *againstProto != "" {
				baseFiles, err = compiler.LoadProtoSource(context.Background(), *againstProto)
				if err != nil {
					fmt.Fprintf(os.Stderr, "against proto error: %v\n", err)
					os.Exit(1)
				}
			}
			baseSurfaces := compileSurfacesOrExit(baseFiles, againstPaths, "against ")
			baseRep := audit.AnalyzeWithOptions(baseFiles, baseSurfaces, opts)
			rep.Diff = audit.Diff(baseRep, rep)
		}

		switch *format {
		case "text":
			fmt.Print(rep.FormatText())
		case "markdown":
			fmt.Print(rep.FormatMarkdown())
		case "json":
			b, err := rep.FormatJSON()
			if err != nil {
				fmt.Fprintf(os.Stderr, "json error: %v\n", err)
				os.Exit(1)
			}
			fmt.Println(string(b))
		default:
			fmt.Fprintf(os.Stderr, "error: unsupported -format %q (expected text, markdown, or json)\n", *format)
			os.Exit(1)
		}
		if rep.HasErrors() || (*strict && (rep.HasWarnings() || (rep.Diff != nil && len(rep.Diff.GuardRemoved) > 0))) {
			os.Exit(1)
		}

	case "breaking":
		fs := flag.NewFlagSet("breaking", flag.ExitOnError)
		protoSrc := fs.String("proto", "proto", "path to Core protobuf root directory or .binpb FileDescriptorSet")
		againstPath := fs.String("against", "", "path to baseline surface YAML spec")
		specPath := fs.String("spec", "", "path to candidate surface YAML spec")
		format := fs.String("format", "text", "output format: text or markdown")
		_ = fs.Parse(os.Args[2:])
		if *againstPath == "" || *specPath == "" {
			fmt.Fprintln(os.Stderr, "error: -against and -spec are required")
			os.Exit(1)
		}
		files, err := compiler.LoadProtoSource(context.Background(), *protoSrc)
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
		if *format == "markdown" {
			fmt.Print(breaking.FormatMarkdown(curr.Spec.Surface, changes))
			if len(changes) > 0 {
				os.Exit(1)
			}
			return
		}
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

func compileSurfacesOrExit(files *protoregistry.Files, specPaths []string, labelPrefix string) []*compiler.CompiledSurface {
	surfaces := make([]*compiler.CompiledSurface, 0, len(specPaths))
	for _, sp := range specPaths {
		s, err := spec.LoadFile(sp)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%sspec error (%s): %v\n", labelPrefix, sp, err)
			os.Exit(1)
		}
		cs, err := compiler.CompileWithFiles(files, s)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%scompile error (%s): %v\n", labelPrefix, sp, err)
			os.Exit(1)
		}
		surfaces = append(surfaces, cs)
	}
	return surfaces
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  facet validate -proto proto -spec path/to/surface.yaml")
	fmt.Fprintln(os.Stderr, "  facet gen      -proto proto -spec path/to/surface.yaml -out path/to/bff_gen.go [-client connect|minimal]")
	fmt.Fprintln(os.Stderr, "  facet openapi  -proto proto -spec path/to/surface.yaml -out path/to/openapi.yaml")
	fmt.Fprintln(os.Stderr, "  facet audit    -proto proto -spec web.yaml -spec mcp.yaml [-exclude-pkg pfx] [-against old.yaml] [-against-proto dir] [-format text|markdown|json] [-strict]")
	fmt.Fprintln(os.Stderr, "  facet breaking -proto proto -against old.yaml -spec new.yaml [-format text|markdown]")
}
