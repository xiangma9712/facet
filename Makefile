.PHONY: proto gen openapi validate audit check-deps vet breaking test lint modernize vuln check quickstart demo

MODULES := . cmd/facet pkg/auth/pqc pkg/authz/grpc examples

proto:
	buf lint
	buf generate

validate:
	go run ./cmd/facet validate -proto proto -spec examples/commerce/surfaces/web.surface.yaml
	go run ./cmd/facet validate -proto proto -spec examples/commerce/surfaces/mcp.surface.yaml

audit:
	go run ./cmd/facet audit -proto proto -spec examples/commerce/surfaces/web.surface.yaml -spec examples/commerce/surfaces/mcp.surface.yaml -strict

check-deps:
	@if GOWORK=off go list -m all | grep -E 'cloudflare/circl|cel\.dev/cel-go|bufbuild/protocompile|gopkg\.in/yaml\.v3|google\.golang\.org/grpc'; then \
		echo "ERROR: root go.mod/SBOM must not include optional/CLI/gRPC dependencies"; \
		exit 1; \
	fi
	@if go list -f '{{.Imports}}' ./pkg/auth | grep -q circl; then \
		echo "ERROR: pkg/auth must not import cloudflare/circl directly"; \
		exit 1; \
	fi
	@if go -C examples list -f '{{.Imports}}' ./quickstart/gen/webbff | grep -E 'facet/pkg/|connectrpc\.com/connect'; then \
		echo "ERROR: minimal quickstart BFF must not import facet/pkg/* or connectrpc.com/connect"; \
		exit 1; \
	fi

gen:
	go run ./cmd/facet gen -proto proto -spec examples/commerce/surfaces/web.surface.yaml -out examples/commerce/gen/webbff/bff_gen.go
	go run ./cmd/facet gen -proto proto -spec examples/commerce/surfaces/mcp.surface.yaml -out examples/commerce/gen/mcpbff/bff_gen.go
	go run ./cmd/facet gen -proto proto -spec examples/commerce/surfaces/web.surface.yaml -out examples/quickstart/gen/webbff/bff_gen.go -client minimal

openapi:
	go run ./cmd/facet openapi -proto proto -spec examples/commerce/surfaces/web.surface.yaml -out examples/commerce/gen/webbff/openapi.yaml

breaking:
	go run ./cmd/facet breaking -proto proto -against examples/commerce/surfaces/web.surface.yaml -spec examples/commerce/surfaces/web.surface.yaml
	go run ./cmd/facet breaking -proto proto -against examples/commerce/surfaces/mcp.surface.yaml -spec examples/commerce/surfaces/mcp.surface.yaml

vet:
	set -e; for m in $(MODULES); do (cd $$m && go vet ./...); done

test:
	set -e; for m in $(MODULES); do (cd $$m && go test -race -v ./...); done

lint:
	set -e; for m in $(MODULES); do (cd $$m && golangci-lint run -c $(CURDIR)/.golangci.yml ./...); done

modernize:
	set -e; for m in $(MODULES); do (cd $$m && out=$$(go fix -diff ./...) && if [ -n "$$out" ]; then echo "$$out"; exit 1; fi); done

vuln:
	set -e; for m in $(MODULES); do (cd $$m && govulncheck ./...); done

check: validate audit check-deps vet lint modernize vuln test breaking

quickstart:
	go run ./examples/quickstart

demo:
	go run ./examples/commerce/cmd/demo
