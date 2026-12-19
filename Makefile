.PHONY: proto gen openapi validate audit breaking test lint modernize vuln check quickstart demo

proto:
	buf lint
	buf generate

validate:
	go run ./cmd/facet validate -proto proto -spec examples/commerce/surfaces/web.surface.yaml
	go run ./cmd/facet validate -proto proto -spec examples/commerce/surfaces/mcp.surface.yaml

audit:
	go run ./cmd/facet audit -proto proto -spec examples/commerce/surfaces/web.surface.yaml -spec examples/commerce/surfaces/mcp.surface.yaml -strict

gen:
	go run ./cmd/facet gen -proto proto -spec examples/commerce/surfaces/web.surface.yaml -out examples/commerce/gen/webbff/bff_gen.go
	go run ./cmd/facet gen -proto proto -spec examples/commerce/surfaces/mcp.surface.yaml -out examples/commerce/gen/mcpbff/bff_gen.go
	go run ./cmd/facet gen -proto proto -spec examples/commerce/surfaces/web.surface.yaml -out examples/quickstart/gen/webbff/bff_gen.go -client minimal

openapi:
	go run ./cmd/facet openapi -proto proto -spec examples/commerce/surfaces/web.surface.yaml -out examples/commerce/gen/webbff/openapi.yaml

breaking:
	go run ./cmd/facet breaking -proto proto -against examples/commerce/surfaces/web.surface.yaml -spec examples/commerce/surfaces/web.surface.yaml
	go run ./cmd/facet breaking -proto proto -against examples/commerce/surfaces/mcp.surface.yaml -spec examples/commerce/surfaces/mcp.surface.yaml

test:
	go test -race -v ./...

lint:
	golangci-lint run ./...

modernize:
	go fix -diff ./...

vuln:
	govulncheck ./...

check: validate audit lint modernize vuln test breaking

quickstart:
	go run ./examples/quickstart

demo:
	go run ./examples/commerce/cmd/demo
