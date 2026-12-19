.PHONY: proto gen validate test demo

proto:
	buf lint
	buf generate

validate:
	go run ./cmd/facet validate -proto proto -spec examples/commerce/surfaces/web.surface.yaml
	go run ./cmd/facet validate -proto proto -spec examples/commerce/surfaces/mcp.surface.yaml

gen:
	go run ./cmd/facet gen -proto proto -spec examples/commerce/surfaces/web.surface.yaml -out examples/commerce/gen/webbff/bff_gen.go
	go run ./cmd/facet gen -proto proto -spec examples/commerce/surfaces/mcp.surface.yaml -out examples/commerce/gen/mcpbff/bff_gen.go

test:
	go test -race -v ./...

demo:
	go run ./examples/commerce/cmd/demo
