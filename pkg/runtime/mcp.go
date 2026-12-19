package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	"github.com/xiangma9712/facet/pkg/auth"
	"github.com/xiangma9712/facet/pkg/tracectx"
)

// MCPToolAnnotations describes MCP tool behavioral hints for AI agents and clients.
type MCPToolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint,omitempty"`
	DestructiveHint bool `json:"destructiveHint,omitempty"`
	IdempotentHint  bool `json:"idempotentHint,omitempty"`
}

// MCPTool is a registered tool exposed by a generated Facet MCP surface.
type MCPTool struct {
	Name                string                                                        `json:"name"`
	Description         string                                                        `json:"description"`
	InputSchema         map[string]any                                                `json:"inputSchema"`
	Annotations         MCPToolAnnotations                                            `json:"annotations,omitempty"`
	AuthMode            string                                                        `json:"-"` // "required" (default), "optional", or "public"
	RequireConfirmation bool                                                          `json:"-"`
	Handler             func(ctx context.Context, args json.RawMessage) (any, error) `json:"-"`
}

// MCPServer serves a lightweight JSON-RPC 2.0 MCP endpoint over HTTP (Streamable HTTP style)
// with built-in Token Exchange, RFC 9728 WWW-Authenticate challenges, and cryptographic
// ConfirmationVerifier enforcement for destructive AI agent tools.
type MCPServer struct {
	ServerName           string
	Version              string
	Adapter              auth.AuthAdapter
	Exchanger            auth.TokenExchanger
	ConfirmationVerifier auth.ConfirmationVerifier
	tools                map[string]MCPTool
	toolOrder            []string
}

func NewMCPServer(name, version string, adapter auth.AuthAdapter, exchanger auth.TokenExchanger) *MCPServer {
	return &MCPServer{
		ServerName: name,
		Version:    version,
		Adapter:    adapter,
		Exchanger:  exchanger,
		tools:      make(map[string]MCPTool),
	}
}

func (s *MCPServer) RegisterTool(tool MCPTool) {
	if tool.AuthMode == "" {
		tool.AuthMode = "required"
	}
	if _, exists := s.tools[tool.Name]; !exists {
		s.toolOrder = append(s.toolOrder, tool.Name)
	}
	s.tools[tool.Name] = tool
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      any           `json:"id,omitempty"`
	Result  any           `json:"result,omitempty"`
	Error   *jsonRPCError `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
	Meta      struct {
		ConfirmationToken string `json:"confirmation_token"`
	} `json:"_meta"`
}

func (s *MCPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req jsonRPCRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteJSON(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "invalid json-rpc payload"},
		})
		return
	}

	switch req.Method {
	case "initialize":
		WriteJSON(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2025-03-26",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{
					"name":    s.ServerName,
					"version": s.Version,
				},
			},
		})
	case "tools/list":
		list := make([]MCPTool, 0, len(s.toolOrder))
		for _, name := range s.toolOrder {
			list = append(list, s.tools[name])
		}
		WriteJSON(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": list},
		})
	case "tools/call":
		var params mcpCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			WriteJSON(w, http.StatusOK, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "invalid tools/call params"},
			})
			return
		}
		tool, ok := s.tools[params.Name]
		if !ok {
			WriteJSON(w, http.StatusOK, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("unknown tool %q", params.Name)},
			})
			return
		}

		ctx, sc := StartHTTPTrace(w, r)
		authCtx, err := s.authenticateToolCall(r.WithContext(ctx), tool, params)
		if err != nil {
			if isToolError(err) {
				hint := map[string]any{
					"error_code":            "confirmation_invalid",
					"tool":                  tool.Name,
					"requires_confirmation": true,
					"message":               err.Error(),
					"trace_id":              sc.TraceID,
					"span_id":               sc.SpanID,
				}
				WriteJSON(w, http.StatusOK, jsonRPCResponse{
					JSONRPC: "2.0",
					ID:      req.ID,
					Result: map[string]any{
						"isError":           true,
						"structuredContent": hint,
						"content": []map[string]any{
							{"type": "text", "text": err.Error()},
						},
					},
				})
				return
			}
			// Return HTTP 401 + WWW-Authenticate (RFC 9728) so MCP clients trigger OAuth 2.1 discovery.
			WriteAuthError(w, err)
			return
		}

		out, err := tool.Handler(authCtx, params.Arguments)
		if err != nil {
			msg, hint := sanitizeMCPError(tool, params.Arguments, sc, err)
			WriteJSON(w, http.StatusOK, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError":           true,
					"structuredContent": hint,
					"content": []map[string]any{
						{"type": "text", "text": msg},
					},
				},
			})
			return
		}

		encoded, err := json.Marshal(out)
		if err != nil {
			WriteJSON(w, http.StatusInternalServerError, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32603, Message: err.Error()},
			})
			return
		}
		WriteJSON(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"structuredContent": out,
				"content": []map[string]any{
					{"type": "text", "text": string(encoded)},
				},
			},
		})
	default:
		WriteJSON(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("method %q not supported", req.Method)},
		})
	}
}

type confirmationRejectedError struct{ err error }

func (e confirmationRejectedError) Error() string { return e.err.Error() }
func (e confirmationRejectedError) Unwrap() error { return e.err }

func isToolError(err error) bool {
	_, ok := err.(confirmationRejectedError)
	return ok
}

func (s *MCPServer) authenticateToolCall(r *http.Request, tool MCPTool, params mcpCallParams) (context.Context, error) {
	if tool.AuthMode == "public" {
		return r.Context(), nil
	}
	if tool.AuthMode == "optional" {
		ctx, _, err := ExchangeOptionalRequestContext(r.Context(), r, s.Adapter, s.Exchanger, auth.ExchangeOptions{})
		return ctx, err
	}

	id, err := s.Adapter.Authenticate(r.Context(), r)
	if err != nil {
		return nil, err
	}

	opts := auth.ExchangeOptions{}
	if tool.RequireConfirmation {
		confToken := params.Meta.ConfirmationToken
		if confToken == "" {
			confToken = r.Header.Get("X-MCP-Confirmation-Token")
		}
		// Only promote AssuranceUserConfirmed if a configured ConfirmationVerifier
		// cryptographically validates the confirmation ticket for this exact subject/tool/args.
		if confToken != "" {
			if s.ConfirmationVerifier == nil {
				return nil, confirmationRejectedError{fmt.Errorf("confirmation_token supplied but no ConfirmationVerifier is configured")}
			}
			if err := s.ConfirmationVerifier.VerifyConfirmation(r.Context(), auth.ConfirmationRequest{
				HTTPRequest:       r,
				Identity:          id,
				ToolName:          tool.Name,
				RawArgs:           params.Arguments,
				ConfirmationToken: confToken,
			}); err != nil {
				return nil, confirmationRejectedError{err}
			}
			opts.ExtraAssurances = append(opts.ExtraAssurances, auth.AssuranceUserConfirmed)
		}
	}

	token, principal, err := s.Exchanger.Exchange(id, opts)
	if err != nil {
		return nil, err
	}
	ctx := auth.ContextWithPrincipal(r.Context(), principal)
	ctx = auth.ContextWithRawToken(ctx, token)
	return ctx, nil
}

func sanitizeMCPError(tool MCPTool, rawArgs json.RawMessage, sc tracectx.SpanContext, err error) (string, map[string]any) {
	hint := map[string]any{
		"tool":     tool.Name,
		"trace_id": sc.TraceID,
		"span_id":  sc.SpanID,
	}
	code := connect.CodeOf(err)
	hint["error_code"] = code.String()

	if code == connect.CodeInternal {
		hint["message"] = "internal server error"
		hint["retryable"] = true
		return "internal server error", hint
	}

	msg := err.Error()
	hint["message"] = msg
	if tool.RequireConfirmation && code == connect.CodePermissionDenied && strings.Contains(msg, "confirmation") {
		hint["error_code"] = "confirmation_required"
		hint["requires_confirmation"] = true
		hint["next_action"] = "Obtain a signed confirmation_token from the user/host for this exact tool and arguments, then retry with _meta.confirmation_token."
		var argsObj any
		if len(rawArgs) > 0 && json.Unmarshal(rawArgs, &argsObj) == nil {
			hint["arguments"] = argsObj
		}
	}
	return msg, hint
}
