package codegen

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/xiangma9712/facet/internal/compiler"
	"gopkg.in/yaml.v3"
)

// GenerateOpenAPI31 generates an OpenAPI 3.1.0 YAML document from an HTTP CompiledSurface IR
// so Web, Mobile, and External API consumers can generate typed client SDKs directly.
func GenerateOpenAPI31(cs *compiler.CompiledSurface) ([]byte, error) {
	if cs.Spec.Transport.Type != "http" {
		return nil, fmt.Errorf("openapi generation requires transport.type == http (got %q)", cs.Spec.Transport.Type)
	}

	schemas := map[string]any{
		"ErrorResponse": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"error": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"code":     map[string]any{"type": "string"},
						"message":  map[string]any{"type": "string"},
						"trace_id": map[string]any{"type": "string"},
						"span_id":  map[string]any{"type": "string"},
						"fields": map[string]any{
							"type":                 "object",
							"additionalProperties": map[string]any{"type": "string"},
						},
					},
					"required": []string{"code", "message"},
				},
			},
			"required": []string{"error"},
		},
	}

	// Emit Named Views as reusable component schemas.
	viewNames := make([]string, 0, len(cs.Views))
	for k := range cs.Views {
		viewNames = append(viewNames, k)
	}
	sort.Strings(viewNames)
	for _, vname := range viewNames {
		v := cs.Views[vname]
		props := map[string]any{}
		req := make([]string, 0, len(v.Fields))
		for _, f := range v.Fields {
			props[f.OutputName] = goTypeToOpenAPISchema(f.GoType)
			req = append(req, f.OutputName)
		}
		schemas[v.Name] = map[string]any{
			"type":       "object",
			"properties": props,
			"required":   req,
		}
	}

	paths := map[string]map[string]any{}

	for _, op := range cs.Operations {
		opPascal := goExported(op.Spec.Name)
		method := strings.ToLower(op.Spec.HTTP.Method)
		path := op.Spec.HTTP.Path
		pathParams := extractPathParams(path)

		// Response schema
		respSchemaName := opPascal + "Response"
		respProps := map[string]any{}
		respReq := make([]string, 0, len(op.Output))
		for _, out := range op.Output {
			respProps[out.Name] = outputFieldOpenAPISchema(out)
			if !out.IsNullable {
				respReq = append(respReq, out.Name)
			}
		}
		respSchema := map[string]any{
			"type":       "object",
			"properties": respProps,
		}
		if len(respReq) > 0 {
			respSchema["required"] = respReq
		}
		schemas[respSchemaName] = respSchema

		var params []any
		bodyProps := map[string]any{}
		var bodyReq []string

		for _, in := range op.Inputs {
			inSchema := inputFieldOpenAPISchema(in)
			if slices.Contains(pathParams, in.Name) {
				params = append(params, map[string]any{
					"name":     in.Name,
					"in":       "path",
					"required": true,
					"schema":   inSchema,
				})
				continue
			}
			if hdrName, ok := op.Spec.HTTP.Headers[in.Name]; ok {
				params = append(params, map[string]any{
					"name":     hdrName,
					"in":       "header",
					"required": in.Required,
					"schema":   inSchema,
				})
				continue
			}
			isQuery := slices.Contains(op.Spec.HTTP.Query, in.Name) || method == "get" || method == "delete"
			if isQuery {
				params = append(params, map[string]any{
					"name":     in.Name,
					"in":       "query",
					"required": in.Required,
					"schema":   inSchema,
				})
				continue
			}
			bodyProps[in.Name] = inSchema
			bodyReq = append(bodyReq, in.Name)
		}

		successCode := "200"
		if op.Spec.HTTP.Status > 0 {
			successCode = strconv.Itoa(op.Spec.HTTP.Status)
		}
		responses := map[string]any{
			successCode: map[string]any{
				"description": "OK",
				"content": map[string]any{
					"application/json": map[string]any{
						"schema": map[string]any{"$ref": "#/components/schemas/" + respSchemaName},
					},
				},
			},
			"400": map[string]any{
				"description": "Bad Request (validation error)",
				"content": map[string]any{
					"application/json": map[string]any{
						"schema": map[string]any{"$ref": "#/components/schemas/ErrorResponse"},
					},
				},
			},
			"500": map[string]any{
				"description": "Internal Server Error (sanitized with trace_id/span_id)",
				"content": map[string]any{
					"application/json": map[string]any{
						"schema": map[string]any{"$ref": "#/components/schemas/ErrorResponse"},
					},
				},
			},
		}
		if op.AuthMode != "public" {
			responses["401"] = map[string]any{
				"description": "Unauthorized",
				"content": map[string]any{
					"application/json": map[string]any{
						"schema": map[string]any{"$ref": "#/components/schemas/ErrorResponse"},
					},
				},
			}
			responses["403"] = map[string]any{
				"description": "Forbidden",
				"content": map[string]any{
					"application/json": map[string]any{
						"schema": map[string]any{"$ref": "#/components/schemas/ErrorResponse"},
					},
				},
			}
		}

		opDoc := map[string]any{
			"operationId": op.Spec.Name,
			"summary":     op.Spec.Description,
			"responses":   responses,
		}
		if op.Spec.HTTP.Deprecated {
			opDoc["deprecated"] = true
		}
		if op.AuthMode == "public" {
			opDoc["security"] = []any{}
		} else if op.AuthMode == "optional" {
			opDoc["security"] = []any{map[string]any{}, map[string]any{"bearerAuth": []string{}}}
		} else {
			opDoc["security"] = []any{map[string]any{"bearerAuth": []string{}}}
		}
		if len(params) > 0 {
			opDoc["parameters"] = params
		}
		if len(bodyProps) > 0 {
			reqSchemaName := opPascal + "Request"
			schemas[reqSchemaName] = map[string]any{
				"type":       "object",
				"properties": bodyProps,
				"required":   bodyReq,
			}
			opDoc["requestBody"] = map[string]any{
				"required": true,
				"content": map[string]any{
					"application/json": map[string]any{
						"schema": map[string]any{"$ref": "#/components/schemas/" + reqSchemaName},
					},
				},
			}
		}

		if paths[path] == nil {
			paths[path] = map[string]any{}
		}
		paths[path][method] = opDoc
	}

	doc := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":   fmt.Sprintf("Facet %s surface API", cs.Spec.Surface),
			"version": cs.Spec.Version,
		},
		"paths": paths,
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]any{
					"type":   "http",
					"scheme": "bearer",
				},
			},
			"schemas": schemas,
		},
	}

	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal openapi 3.1 yaml: %w", err)
	}
	return out, nil
}

func inputFieldOpenAPISchema(in *compiler.CompiledInputField) map[string]any {
	s := map[string]any{"type": in.JSONType}
	if in.JSONType == "array" {
		s["items"] = map[string]any{"type": in.JSONItemsType}
	}
	if in.Min != nil {
		s["minimum"] = *in.Min
	}
	if in.Max != nil {
		s["maximum"] = *in.Max
	}
	if in.MinLength != nil {
		s["minLength"] = *in.MinLength
	}
	if in.MaxLength != nil {
		s["maxLength"] = *in.MaxLength
	}
	if in.Pattern != "" {
		s["pattern"] = in.Pattern
	}
	if len(in.Enum) > 0 {
		s["enum"] = in.Enum
	}
	return s
}

func outputFieldOpenAPISchema(out *compiler.CompiledOutputField) map[string]any {
	if out.IsView {
		ref := map[string]any{"$ref": "#/components/schemas/" + out.ViewName}
		if out.IsViewList {
			return map[string]any{"type": "array", "items": ref}
		}
		return ref
	}
	if out.JSONType == "array" {
		return map[string]any{
			"type":  "array",
			"items": map[string]any{"type": out.JSONItemsType},
		}
	}
	return map[string]any{"type": out.JSONType}
}

func goTypeToOpenAPISchema(goType string) map[string]any {
	switch goType {
	case "int32":
		return map[string]any{"type": "integer", "format": "int32"}
	case "int64":
		return map[string]any{"type": "integer", "format": "int64"}
	case "uint32", "uint64":
		return map[string]any{"type": "integer"}
	case "float32", "float64":
		return map[string]any{"type": "number"}
	case "bool":
		return map[string]any{"type": "boolean"}
	default:
		return map[string]any{"type": "string"}
	}
}
