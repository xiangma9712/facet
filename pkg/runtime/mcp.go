package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/xiangma9712/facet/pkg/auth"
)

// MCPToolAnnotations describes MCP tool behavioral hints for AI agents and clients.
type MCPToolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint,omitempty"`
	DestructiveHint bool `json:"destructiveHint,omitempty"`
	IdempotentHint  bool `json:"idempotentHint,omitempty"`
}

// MCPTool is a registered tool exposed by a generated Facet MCP surface.
type MCPTool struct {
	Name                string             `json:"name"`
	Description         string             `json:"description"`
	InputSchema         map[string]any     `json:"inputSchema"`
	Annotations         MCPToolAnnotations `json:"annotations,omitempty"`
	RequireConfirmation bool                                                 `json:"-"`
	Handler             func(ctx context.Context, args json.RawMessage) (any, error) `json:"-"`
}

// MCPServer serves a lightweight JSON-RPC 2.0 MCP endpoint over HTTP (Streamable HTTP style)
// with built-in Token Exchange and confirmation assurance propagation.
type MCPServer struct {
	ServerName string
	Version    string
	Adapter    auth.AuthAdapter
	Exchanger  auth.TokenExchanger
	tools      map[string]MCPTool
	toolOrder  []string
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
		UserConfirmed bool `json:"user_confirmed"`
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

		opts := auth.ExchangeOptions{}
		// Only promote UserConfirmed assurance when the caller explicitly confirmed the action.
		if params.Meta.UserConfirmed || r.Header.Get("X-MCP-User-Confirmed") == "true" {
			opts.ExtraAssurances = append(opts.ExtraAssurances, auth.AssuranceUserConfirmed)
		}

		ctx, _, err := ExchangeRequestContext(r.Context(), r, s.Adapter, s.Exchanger, opts)
		if err != nil {
			WriteJSON(w, http.StatusUnauthorized, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32001, Message: fmt.Sprintf("authentication failed: %v", err)},
			})
			return
		}

		out, err := tool.Handler(ctx, params.Arguments)
		if err != nil {
			WriteJSON(w, http.StatusOK, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]any{
						{"type": "text", "text": err.Error()},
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
